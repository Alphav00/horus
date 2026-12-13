# Sources

Primary source read on 2026-12-13:

| Source | Type | What this skill takes from it |
| --- | --- | --- |
| [yh-yao/awesome-agent-graph-engineering](https://github.com/yh-yao/awesome-agent-graph-engineering) | curated list (Apache-2.0) | Working definition, the eight minimum criteria, the four single-loop failure modes and their graph responses, the design/run/evolution artifact split, typed edge names, the minimal contract shape, and the design principles |
| [README (raw)](https://raw.githubusercontent.com/yh-yao/awesome-agent-graph-engineering/main/README.md) | document | The exact wording of the criteria, contract fields, and pitfalls used above |

## Linked by that list (not opened while writing this skill)

- Carlos E. Perez, *From Loop Engineering to Graph Engineering?* (X thread): https://x.com/IntuitMachine/status/2068808668393451770
- Addy Osmani, *Loop Engineering*: https://addyosmani.com/blog/loop-engineering/ and *Own the Outer Loop*: https://addyosmani.com/blog/own-the-outer-loop/
- Anthropic, *Building Effective Agents*: https://www.anthropic.com/engineering/building-effective-agents
- OpenAI, *A Practical Guide to Building Agents*: https://openai.com/business/guides-and-resources/a-practical-guide-to-building-ai-agents/
- Huang et al., *Large Language Models Cannot Self-Correct Reasoning Yet* (ICLR 2024, negative result): https://proceedings.iclr.cc/paper_files/paper/2024/hash/8b4add8b0aa8749d80a34ca5d941c355-Abstract-Conference.html
- *Why Do Multi-Agent LLM Systems Fail?*: https://arxiv.org/abs/2503.13657
- Zhuge et al., *Language Agents as Optimizable Graphs*: https://arxiv.org/abs/2402.16823
- Zhang et al., *G-Designer*: https://proceedings.mlr.press/v267/zhang25cu.html
- Zhang et al., *AFlow* (ICLR 2025): https://proceedings.iclr.cc/paper_files/paper/2025/hash/5492ecbce4439401798dcd2c90be94cd-Abstract-Conference.html
- Qian et al., *MacNet* (ICLR 2025): https://proceedings.iclr.cc/paper_files/paper/2025/hash/66a026c0d17040889b50f0dfa650e5e0-Abstract-Conference.html
- Wang et al., *AgentDropout* (ACL 2025): https://aclanthology.org/2025.acl-long.1170/
- Du et al., *Multi-LLM Debate* (NeurIPS 2024): https://proceedings.neurips.cc/paper_files/paper/2024/hash/32e07a110c6c6acf1afbf2bf82b614ad-Abstract-Conference.html
- LangGraph: https://docs.langchain.com/oss/python/langgraph/overview; AutoGen GraphFlow: https://microsoft.github.io/autogen/dev/user-guide/agentchat-user-guide/graph-flow.html; Microsoft Agent Framework: https://learn.microsoft.com/en-gb/agent-framework/; Temporal: https://temporal.io/
- Model Context Protocol: https://modelcontextprotocol.io/docs/learn/architecture; A2A specification: https://github.com/a2aproject/A2A/blob/main/docs/specification.md
- AgentBench (ICLR 2024) and MultiAgentBench (ACL 2025): benchmarks for agent and coordination behavior

## Unverified

- The content of every linked paper, guide, and framework document above. Only the curated list's summaries were read.
- The X thread by Carlos E. Perez (the origin thesis). It could not be read here.
- Two entries with 2026 identifiers: *Towards a Science of Scaling Agent Systems* (arXiv 2512.08296) and *Single-Agent LLMs Outperform Multi-Agent Systems Under Equal Thinking Token Budgets* (arXiv 2604.02460). Their identifiers and claims were not checked.
- The list's own metadata: "62 resources", snapshot date 2026-07-20. Taken from the README, not counted or re-dated.
- Vendor feature claims for LangGraph, AutoGen Graph Flow, Microsoft Agent Framework, CrewAI, Temporal, MCP, and A2A. These are product documentation, not independent evidence.
- Whether the described patterns improve outcomes in production. The list itself warns that its labels are not quality ratings.
