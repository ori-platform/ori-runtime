# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The accepted configuration set's durable record (runtime-config-orchestration/v1).

`location` decides where the record lives, from where the running release is
installed and never from `--config` or a document. `record` is its closed
format and reader; `transitions` decides each arrival and start over it, with
no I/O; `lock` serializes acceptance and `_commit` is the record's one writer.
"""
