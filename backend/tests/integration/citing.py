"""Scripted models cannot know evidence IDs in advance. `@citing` on a scripted
provider makes an investigation `finish` that names none cite the one the
prompt shows last: the re-check it just ran. A step that sets
`cited_evidence_ids` is left alone.
"""

from __future__ import annotations

import re
from typing import Any

from offensivex.agents.runtime import AgentStep

_REF = re.compile(r'"evidence_id": "(EV-[0-9a-f]{8})"')


def _cite(step: Any, prompt: str) -> Any:
    if not isinstance(step, AgentStep) or step.action != "finish":
        return step
    output = step.output or {}
    if "still_present" not in output or "cited_evidence_ids" in output:
        return step
    shown = _REF.findall(prompt)
    return step.model_copy(update={"output": {**output, "cited_evidence_ids": shown[-1:]}})


def citing[T: type](cls: T) -> T:
    original = cls.generate_structured

    async def generate_structured(self: Any, *, prompt: str, schema: type, **params: Any) -> Any:
        return _cite(await original(self, prompt=prompt, schema=schema, **params), prompt)

    cls.generate_structured = generate_structured
    return cls
