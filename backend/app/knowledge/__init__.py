"""Workflow knowledge base and retrieval (RAG).

The knowledge base holds what a security firm works from: standard operating procedures, the workflow templates the
Service Manager runs, the tool and action documentation, the policy gate rules, a failure-handling playbook, and logs
of this workspace's own finished cases. Retrieval grounds three things, each with source references:

- workflow planning: every planned task is linked to the procedure sections it follows (event `plan_grounded`);
- step generation: a natural-language instruction becomes an ordered, cited step list (`rag.plan_from_instruction`);
- failure handling: a failed step gets a suggestion drawn from the playbook and similar past cases (`failure_advice`).

The rules stay the source of truth. Retrieved text is reference material: it never changes a finding, score, label,
action or approval, and a model that drafts from it may only cite references it was given.
"""
