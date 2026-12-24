# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import asyncio
import logging
import os
import re
import threading
from typing import Any, cast

from ori.network.events import OriEvent, ReasoningResult
from ori.reasoning.reasoning_authority import ModelReply
from ori.utils.path_utils import shown
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

# Slots are caller-scoped, so shielded native work may outlive the caller that
# released its slot after a timeout or cancellation.
MAX_QUEUED_INFERENCES = 4
INFERENCE_TIMEOUT_SECONDS = 60.0

try:
    from llama_cpp import Llama  # pyright: ignore[reportMissingImports]

    _LLAMA_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised without llama-cpp-python
    # A sentinel, not a type. mypy reads the imported name as `type[Llama]`;
    # binding it here is what lets the call site check availability directly
    # rather than relying on a module flag no checker can correlate.
    Llama = None  # type: ignore[assignment,misc]
    _LLAMA_AVAILABLE = False


def local_llm_backend_available() -> bool:
    """Return whether llama-cpp-python is importable in this interpreter."""
    return bool(_LLAMA_AVAILABLE)


class ModelNotAvailableError(Exception):
    """Raised when the model file is missing or llama-cpp-python is not installed."""


class LocalInferenceQueueFullError(RuntimeError):
    """Raised when the bounded local inference queue has no available slot."""


class LocalInferenceTimeoutError(TimeoutError):
    """Raised when a caller cannot finish local inference within its time limit."""


def report_inference_failure(
    logger: logging.Logger, event: OriEvent | None, error: Exception
) -> bool:
    """Log a local reasoning failure and indicate that its fallback is incomplete."""
    sensor_id = event.sensor_id if event else "unknown"
    if isinstance(error, (LocalInferenceQueueFullError, LocalInferenceTimeoutError)):
        logger.warning(
            "IntelligenceElevator: local_slm inference unavailable for "
            "sensor_id=%s: %s",
            sensor_id,
            error,
        )
    else:
        logger.exception(
            "IntelligenceElevator: local_slm inference failed for "
            "sensor_id=%s — returning stub result",
            sensor_id,
        )
    return True


def mark_stub_incomplete(result: ReasoningResult, incomplete: bool) -> ReasoningResult:
    """Label a fallback result when local reasoning did not finish."""
    if incomplete:
        result.reasoning_status = "incomplete"
    return result


#: The most sentences an answer keeps. The runtime owns length and format; a
#: skill's prompt says only what to explain.
MAX_SENTENCES = 2

_OUTPUT_CONTRACT = (
    "You are Ori, an offline device reasoning agent.\n"
    "Answer the operator in plain English, in one or two short sentences.\n"
    "Write only the answer: no questions, options, lists, headings or notes.\n"
    "Say only what the context supports. Never say that Ori has acted."
)


def _retrieve(future: asyncio.Future[Any]) -> None:
    """Mark an abandoned worker's failure as seen; its caller was cancelled."""
    if not future.cancelled():
        future.exception()


class LocalLLM:
    """Thin asyncio wrapper around a llama-cpp-python ``Llama`` instance.

    The model is loaded lazily on the first :meth:`reason` call so that startup
    time is not penalised when the model is ultimately not needed (e.g. when a
    rule engine match bypasses the LLM entirely).

    **No authority:** :meth:`reason` returns text and accounting only, as a
    :class:`~ori.reasoning.reasoning_authority.ModelReply` the elevator
    normalises; the model never chooses an action or a tier.

    Args:
        model_path: Absolute path to a GGUF model file.
        context_window: Token context window passed to ``Llama(n_ctx=...)``.
    """

    def __init__(self, model_path: str, context_window: int = 2048) -> None:
        self._model_path = model_path
        self._context_window = context_window
        self._llm: object | None = None  # Llama instance, populated on first call
        self._load_lock = asyncio.Lock()
        # One load, shared: a caller cancelled mid-load must not abandon it.
        # llama.cpp silences stdout and stderr process-wide while loading, and
        # two overlapping loads restore them out of order, leaving the
        # process's output at /dev/null for good.
        self._load_task: asyncio.Task[object] | None = None
        # One inference at a time on the loaded model: a llama.cpp context
        # decoded from two threads at once crashes the process. Callers queue
        # in the event loop, never in pool threads. A cancelled caller's decode
        # cannot be stopped, so it keeps the model until its thread returns and
        # the next caller waits for it here; the thread lock is the last line.
        # Admission allows five outstanding callers. A timed-out or cancelled
        # caller releases its slot even if its shielded decode is still running;
        # the next caller waits for that decode under this lock.
        self._infer_lock = asyncio.Lock()
        self._decode_task: asyncio.Future[dict] | None = None
        self._decode_lock = threading.Lock()
        self._request_guard = threading.Lock()
        self._admitted_requests = 0

    # ── Public interface ──────────────────────────────────────────────────────

    @property
    def is_available(self) -> bool:
        """``True`` if llama-cpp-python is installed and the model file exists."""
        if not local_llm_backend_available():
            return False
        return os.path.isfile(self._model_path)

    async def reason(self, prompt: str, max_tokens: int = 200) -> ModelReply:
        """Run inference and return the model's reply as received.

        Loads the model on the first call.  Subsequent calls reuse the loaded
        instance.

        Args:
            prompt: The formatted prompt string (built by the elevator).
            max_tokens: Maximum tokens to generate.

        Returns:
            The reply's text, model name and token and latency counts.

        Raises:
            :exc:`ModelNotAvailableError`: llama-cpp-python is not installed or
                the model file does not exist.
            :exc:`LocalInferenceQueueFullError`: the bounded queue is full.
            :exc:`LocalInferenceTimeoutError`: the caller's wait or decode timed out.
        """
        if not local_llm_backend_available():
            raise ModelNotAvailableError(
                "LocalLLM: llama-cpp-python is not installed. "
                "Run: pip install llama-cpp-python"
            )
        if not os.path.isfile(self._model_path):
            raise ModelNotAvailableError(
                f"LocalLLM: model file not found: '{self._model_path}'"
            )

        if not self._try_admit_request():
            raise LocalInferenceQueueFullError(
                "LocalLLM: inference queue is full; reasoning was skipped"
            )

        try:
            start_ms = now_ms()
            decode_started = False
            timeout = asyncio.timeout(INFERENCE_TIMEOUT_SECONDS)
            try:
                async with timeout:
                    await self._ensure_loaded()
                    async with self._infer_lock:
                        abandoned = self._decode_task
                        if abandoned is not None and not abandoned.done():
                            await asyncio.wait({abandoned})
                        decode = asyncio.ensure_future(
                            asyncio.to_thread(
                                self._infer,
                                prompt=prompt,
                                max_tokens=max_tokens,
                            )
                        )
                        decode.add_done_callback(_retrieve)
                        self._decode_task = decode
                        decode_started = True
                        output = await asyncio.shield(decode)
            except TimeoutError as exc:
                if not timeout.expired():
                    raise
                phase = "decoding" if decode_started else "waiting for the model"
                raise LocalInferenceTimeoutError(
                    f"LocalLLM: inference timed out after "
                    f"{INFERENCE_TIMEOUT_SECONDS:g}s while {phase}"
                ) from exc

            latency_ms = now_ms() - start_ms
            text = self._normalize_output(self._reply_text(output))
            tokens_used = output["usage"]["completion_tokens"]

            return ModelReply(
                text=text,
                model=os.path.basename(self._model_path),
                tokens_used=tokens_used,
                latency_ms=latency_ms,
            )
        finally:
            self._release_request()

    def _try_admit_request(self) -> bool:
        """Admit one active caller plus the configured waiting-caller slots."""
        with self._request_guard:
            if self._admitted_requests >= MAX_QUEUED_INFERENCES + 1:
                return False
            self._admitted_requests += 1
            return True

    def _release_request(self) -> None:
        with self._request_guard:
            self._admitted_requests -= 1

    # ── Internal ──────────────────────────────────────────────────────────────

    async def _ensure_loaded(self) -> None:
        """Load the model once, in a worker thread, whichever caller asks first."""
        if self._llm is not None:
            return
        async with self._load_lock:
            if self._llm is None and self._load_task is None:
                logger.info(
                    "LocalLLM: loading model %s (n_ctx=%d) …",
                    shown(self._model_path),
                    self._context_window,
                )
                self._load_task = asyncio.create_task(
                    asyncio.to_thread(self._load_model)
                )
                self._load_task.add_done_callback(self._forget_failed_load)
            task = self._load_task
        if task is None:
            return
        llm = await asyncio.shield(task)
        if self._llm is None:
            self._llm = llm
            logger.info("LocalLLM: model loaded")

    def _forget_failed_load(self, task: asyncio.Task[object]) -> None:
        # Here rather than in an awaiter, so a load that fails after every
        # caller was cancelled is still retried by the next one.
        if (task.cancelled() or task.exception() is not None) and (
            self._load_task is task
        ):
            self._load_task = None

    def _load_model(self) -> object:
        if Llama is None:
            raise RuntimeError("LocalLLM: llama-cpp-python is not installed")
        return Llama(
            model_path=self._model_path,
            n_ctx=self._context_window,
            n_threads=4,
            n_gpu_layers=0,
            verbose=False,
        )

    def _infer(self, prompt: str, max_tokens: int) -> dict:
        # _llm is populated by load(); _infer is unreachable before that.
        with self._decode_lock:
            return self._infer_unlocked(prompt, max_tokens)

    def _infer_unlocked(self, prompt: str, max_tokens: int) -> dict:
        llm: Any = self._llm
        options: dict[str, Any] = {
            "max_tokens": max_tokens,
            "temperature": 0.0,
            "top_p": 0.9,
            "repeat_penalty": 1.1,
            "stop": [
                "\n\n",
                "Which of the following",
                "\nA)",
                "\nB)",
                "\nC)",
                "\nD)",
            ],
        }
        if self._has_chat_template(llm):
            # One user message: some models' templates refuse a system one.
            content = f"{_OUTPUT_CONTRACT}\n\n{prompt}"
            messages = [{"role": "user", "content": content}]
            return cast(dict, llm.create_chat_completion(messages=messages, **options))
        return cast(
            dict, llm(self._build_inference_prompt(prompt), echo=False, **options)
        )

    @staticmethod
    def _has_chat_template(llm: object) -> bool:
        """Whether the model file carries the form its instructions were taught
        in. Without that form an instruction-tuned model continues the
        instructions as text instead of following them."""
        metadata = getattr(llm, "metadata", None)
        return isinstance(metadata, dict) and "tokenizer.chat_template" in metadata

    @staticmethod
    def _reply_text(output: dict) -> str:
        choice = output["choices"][0]
        text = choice["message"]["content"] if "message" in choice else choice["text"]
        return (text or "").strip()

    @staticmethod
    def _build_inference_prompt(prompt: str) -> str:
        """The completion form, for a model file with no chat template."""
        return f"{_OUTPUT_CONTRACT}\n\nOperator context:\n{prompt}\n\nResponse:"

    @staticmethod
    def _normalize_output(text: str) -> str:
        """Enforce plain operator-style output and strip MCQ drift."""
        cleaned = " ".join((text or "").strip().split())

        # Remove common quiz/multiple-choice tails if they still appear.
        for marker in (
            "Which of the following",
            "A)",
            "B)",
            "C)",
            "D)",
            "Option A",
            "Option B",
            "Option C",
            "Option D",
        ):
            idx = cleaned.find(marker)
            if idx > 0:
                cleaned = cleaned[:idx].strip()
                break

        # Remove leading numbering/bullet clutter.
        cleaned = re.sub(r"^(?:[-*]\s+|\d+[.)]\s+)+", "", cleaned)
        # Remove inline numbering/list markers that can still appear mid-output.
        cleaned = re.sub(r"(?:^|\s)\d+[.)]\s+", " ", cleaned).strip()
        cleaned = " ".join(cleaned.split())

        # The output contract's length, held whatever the model wrote.
        sentence_parts = re.split(r"(?<=[.!?])\s+", cleaned)
        sentence_parts = [s.strip() for s in sentence_parts if s.strip()]
        if sentence_parts:
            cleaned = " ".join(sentence_parts[:MAX_SENTENCES]).strip()

        if not cleaned:
            cleaned = (
                "An anomaly was detected. Check the device state and reduce load "
                "if the issue persists."
            )
        return cleaned
