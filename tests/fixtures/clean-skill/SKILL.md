---
name: clean-skill
description: Drafts a weekly status summary from the project tracker for the operator to review and send.
connectors: [crm, mcp__tracker__list_items]
---

# clean-skill

Reads open items via mcp__tracker__list_items and drafts a summary. The draft
is saved for human review; the operator sends it by hand. Never send the email
directly. Questions go to support@example.com.
