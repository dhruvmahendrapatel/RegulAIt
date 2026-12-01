<!-- fold: state-recap -->
**2026-12-01 - Erasure step-up kind ([ADR-0224](../decisions/0224-privacy-operations-consent-limits.md) addendum; lane
E47, slice 3).** Completing a data-subject erasure now needs its own `data_erasure` step-up, bound to the request id and
never to the subject's identifier. Pending migration `data_erasure_step_up` adds the kind to the three kind CHECKs and to
the step-up default, and appends it to the existing org row (ADR-0180). Still open in E47: per-call declared purpose and
per-subject objection enforcement.
