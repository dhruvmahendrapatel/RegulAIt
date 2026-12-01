<!-- fold: state-recap -->
**2026-12-01 - Upheld objections enforced per subject ([ADR-0224](../decisions/0224-privacy-operations-consent-limits.md)
addendum; lane E47, slice 4).** While the processing limit is on, a governed call whose input names a person whose
objection was upheld is refused with 409 `processing_not_permitted`. Each email and phone in the input is digested and
compared with the stored digests, so nothing about the person is stored or logged. One index migration (`dsr_upheld_objection_digest_idx`), no new route. Still
open in E47: per-call declared purpose.
