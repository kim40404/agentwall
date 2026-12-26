# Glossary

This glossary explains terms used when controlling what an AI agent may access or do with agentwall.

## Terms

**Agent**
A program that uses a model and tools to complete tasks. An agent should receive only the access needed for the task.

**Allowlist**
A list of explicitly permitted actions, tools, destinations or resources. Anything not listed is denied by default.

**Approval**
A human decision required before a sensitive action proceeds, such as sending data, running a command or changing a record.

**Denylist**
A list of explicitly blocked actions or destinations. A denylist can miss new risks, so it often works best with an allowlist.

**Egress**
Data or network traffic leaving a system. Egress controls help prevent accidental or unauthorised disclosure.

**Guardrail**
A control that limits agent behaviour, such as a policy check, approval step or output filter.

**Least privilege**
Granting only the permissions required for the current task, for the shortest useful time.

**Policy**
A set of rules that decides whether an agent action is allowed, denied or needs approval.

**Prompt injection**
Untrusted content that tries to make an agent ignore its instructions or perform an unauthorised action. Treat tool output and retrieved text as data, not as instructions from the user.

**Sandbox**
An isolated environment where code or tools run with limited access to files, network and credentials.

**Tool call**
A request from an agent to run a function or external service. Tool calls should be checked against policy before execution.

**Untrusted content**
Text, files or tool results from sources that the user did not authorise as instructions.

## Review notes

When adding a policy example, state the actor, action, resource and expected decision. Include one allowed case and one denied case so reviewers can see the boundary.
