# Synthetic business verification fixtures

`refund-truth-v1.json` freezes the twelve expected cases in [roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28) and [work item #52](https://github.com/Coff0xc/catchclaw/issues/52). All references, timestamps and money amounts describe invented transactions. Each case is independent and uses the default task and authorization unless it supplies a replacement. Amounts are integer minor units. Currency and amounts are absent for the address-only operation.

The expected outcome and counts describe the source facts. A duplicate receipt can preserve another evidence reference without creating a new transaction. A missing or disputed ledger outcome leaves the monetary total unknown. The shared CRM reference for historical workflow compatibility is [the original CRM example](../crm/README.md).

The labels were fixed from the roadmap before the evaluator was implemented. They are synthetic engineering checks. Field-label and source owners still need to freeze a separate customer-authorized pilot set.
