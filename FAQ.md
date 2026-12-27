# Frequently Asked Questions

## What is agentwall?

Agentwall is a runtime firewall for AI coding agents. It checks skills and MCP servers before commands run and blocks behaviour such as stealing secrets, contacting unexpected hosts or damaging the local machine.

## Where should new users start?

Start with the README for installation and usage, then read BRIEF.md and the docs folder for design detail. The demo and fixtures folders show example inputs and expected behaviour.

## Which parts of the repository should I know?

The src folder contains the main implementation, bin contains command entry points, python contains Python related code, skills contains bundled skills and test contains automated tests. Root files include action.yml for GitHub Action use and server.json for server metadata.

## What happens when a command is blocked?

Read the block reason first. Check whether the skill or MCP server is trusted, whether it needs the file, secret or network access it requested and whether a narrower permission or configuration change is safer than allowing it.

## How do I report a security problem?

Follow SECURITY.md for sensitive reports. Do not post secrets, tokens or private machine details in a public issue.

## How can I contribute?

Read CONTRIBUTING.md and CODE_OF_CONDUCT.md, keep changes focused, add or update tests in the test folder where relevant and explain the security impact of your change in the pull request.
