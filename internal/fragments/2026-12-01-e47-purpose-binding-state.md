<!-- fold: state-recap -->
**2026-12-01 - Purpose by binding ([ADR-0224](../decisions/0224-privacy-operations-consent-limits.md) addendum; lane
E47, slice 5; owner decision D-2026-12-01-03).** While the processing limit is on, a record linked to a use case permits
a call only while the use case is approved and, for a model call, names the call's agent. A record linked to the
project itself still permits every call in the project. `privacy_purpose_binding = 'project'` is the audited
relaxation (pending migration `privacy_purpose_binding`). E47's code follow-ups are done; option A, a call-declared
purpose list, waits for a customer ask.
