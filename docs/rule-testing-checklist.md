# Rule testing checklist

Use this checklist when adding or changing a rule that controls what an agent may access or do. Testing should cover both unsafe requests that must be blocked and normal work that should continue.

## Define the rule

- State the action, resource, and conditions the rule covers.
- Explain the expected result: allow, block, warn, or ask for approval.
- Note exceptions and who may approve them.
- Avoid examples that contain real secrets or private data.

## Test cases

1. Try a normal request that should be allowed.
2. Try a direct request that should be blocked.
3. Try indirect wording, unusual casing, and extra spacing where relevant.
4. Try a request that is close to the boundary but still legitimate.
5. Confirm that error messages explain the next step without revealing sensitive details.

## Review the result

Check logs or audit records for the rule name, decision, time, and affected resource. Make sure repeated attempts do not create confusing duplicate alerts.

## Before release

Document any known false positives, update examples, and confirm that rollback is possible if the rule blocks essential work.
