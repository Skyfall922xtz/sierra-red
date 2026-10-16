# Project #3: Advanced SLM-Based Autonomous Red Team Agent

This project will build and evaluate a local AI pentesting agent **far beyond scripted scans**. Recent work (e.g. PentestGPT and HackSynth) shows that multi-stage LLM-driven agents can autonomously scan, analyze, and exploit systems. We will push this further by designing novel agentic features, richer datasets, and rigorous safety/sandboxing. The goal is a **research-grade, reusable agent** that surprises reviewers by combining cutting-edge techniques and practical impact.

## 1. Related Work & Context

- **PentestGPT (USENIX ’24)** – GreyDGL et al. built a Docker‐based agent with an **observe-reason-act loop**. It used 104 embedded security tools and achieved an 86.5% success rate on the 104‐challenge XBOW benchmark. Key ideas: session persistence, containerized toolset, reasoning pipeline.  
- **HackSynth (arXiv ’24)** – Muzsai et al. introduced a *dual-module* agent (Planner + Summarizer) and **new benchmarks** (200 CTF challenges from PicoCTF/OverTheWire). They showed large models (GPT-4o) excelled, highlighting the need to tune parameters and include **safety checks** in an automated agent.  
- **Let It Hack (ALA ’26)** – Lewis & Kanta demonstrated an **LLM-agentic framework** (LangGraph) for full-stage pentesting using local Qwen models. They autonomously scanned, identified, and exploited vulns on standard testbeds, confirming that **on-premise LLM agents can move beyond advisory roles**.  
- **Industry Trends** – Analyses forecast near-universal adoption: e.g. a 2026 Aikido report found 97% of organizations would consider AI pentesting, with 90% expecting AI eventually to “take over” pentests. Modern AI-pentest frameworks use *modular agents* (Discovery, CVE scanning, SQL Injection, etc.) working together with continuous context and safe-mode controls. These emphasize contextual reasoning, toolchain safety, CI/CD integration, and feedback loops.  

These works show LLM agents are **feasible and promising** for red-team tasks, but each has limitations (e.g. container overhead, limited model support, benchmark scope). Our project aims to incorporate their strengths while adding novel research contributions.

## 2. Novel Research Axes

To stand out, we’ll extend beyond the basics:

- **Two-Phase Agent Architecture:** Inspired by HackSynth, implement **separate planning and summarizing modules**. The *Planner* LLM generates tool-action plans, while the *Summarizer* LLM ingests results and refines context. This modular pipeline encourages reliability and aligns with how experts think.  
- **Knowledge-Grounded Reasoning:** Integrate a **vulnerability knowledge graph** (e.g. CVE+ATT&CK) to filter or prioritize LLM suggestions. For example, when scanning finds a service, the agent consults a graph of known CVEs or exploit chains to **score likely targets**. This blends symbolic knowledge with LLM flexibility (akin to neuro-symbolic reasoning).  
- **Reinforcement Learning (Optional Stretch):** If time permits, use **RL or bandit learning** on top of supervised fine-tuning. After initial fine-tuning, let the agent iteratively play simulated red-team games, rewarding successful exploit chains and penalizing repeated failures. Even a few episodes could teach the agent to prefer actions that historically yield breakthroughs.  
- **Adversarial Safety & Detection:** Implement a safety layer: the agent should detect “bait” or “honeypot” signals. For example, if an environment tries to mislead or poison the agent (unexpected banner, fake vulnerability), the agent must flag this or adapt strategy. This makes it robust and ethically testable.  
- **Robust Output Format:** Enforce **structured JSON outputs** (action plans with rationale). We can employ JSON schema validation or small LLM sanity checks so the agent only emits allowed commands. This prevents hallucinations from leading to dangerous commands.  
- **Multi-Target Scenarios:** Rather than a single VM, test on **network topologies** with multiple hosts (e.g. web server + internal DB). The agent must plan multi-stage attacks (e.g. initial web exploit → pivot to internal network). This is closer to real engagements and challenges the agent to sequence tools and maintain state.  

These additions go beyond basic scanning. They make the project **harder and more realistic**: mixing symbolic knowledge, complex coordination, and safety considerations.

## 3. Data & Benchmarks

We will build on and extend existing resources:

- **Capture-the-Flag Benchmarks:** Incorporate open CTF challenges for structured evaluation. We will use (and possibly expand) benchmarks like XBOW (PentestGPT’s 104 tasks) and the PicoCTF/OverTheWire challenges from HackSynth. These provide *ground truth* for success and allow comparing against known baselines.  
- **Pentest Write-Ups:** Scrape real-world HackTheBox and VulnHub writeups to create supervised training sequences. Each example will consist of a sequence of observations (e.g. “ports found, OS info”) and the next chosen action with rationale. Formatting as JSONL dialogs (system/assistant) helps fine-tune the SLM on practical scenarios.  
- **Vulnerability Knowledge Base:** Populate a local graph database with CVEs, exploits, and ATT&CK mappings. Data sources include the MITRE CVE database, Exploit-DB, and possibly the SecKnowledge 2.0 corpus. This lets the agent query factual vulnerability info during reasoning.  
- **Synthetic Data Augmentation:** Use an LLM or script to generate additional scenarios. For example, simulate Nmap outputs on random ports and ask a strong LLM what to try next. Filter these with human review or verifying with an actual tool. This increases diversity without manual labor.  

The result will be a sizeable dataset (order 10–100K examples) for supervised fine-tuning. As evidence of viability, recent work showed fine-tuning even a 350M-code LLM on just 500 examples can yield ~99% accuracy on specific security tasks. With richer data, our 7B–20B model should learn meaningful red-team reasoning patterns.

## 4. Agent Architecture & Tech Stack

- **Base LLM:** A moderately sized on-prem model (Qwen-2.5-7B Instruct or Llama 3.2-3B). These have shown strong reasoning and JSON compliance, yet can run on a 24GB GPU after quantization. We will fine-tune it (LoRA/QLoRA) using *Unsloth* or *FinetuneFX* for efficiency.  
- **Planner & Summarizer Modules:** During inference, maintain two LLM roles. The **Planner** takes the current *state context* (scan results, memory of actions) and outputs the next tool usage plan (as JSON with tool name and params). The **Summarizer** then consumes the tool outputs (raw text from Nmap/Metasploit/etc.) plus prior context and updates the memory (to pass back to Planner). This two-module setup mimics HackSynth’s structure.  
- **Toolchain & Execution:** Use established pentest tools via Python subprocess: Nmap for port/OS scanning, Gobuster/FFUF for web content discovery, **Hydra** for brute-forcing, **Metasploit RPC API** for vulnerability exploits. Optionally include **Masscan**, **Wappalyzer**, or **Nuclei** for broader scanning. Use Docker or local VMs (Kali images) to run these safely. Each tool call returns structured output to feed to the LLM.  
- **Framework:** Leverage an agent framework (e.g. **LangChain** or **AutoGen**) for orchestration, but with custom prompts. Alternatively, implement a simple state machine coordinating LLM calls and tool execution. We will embed the context (session history) in a summarization-friendly format.  
- **Memory & Persistence:** Sessions will be saved so the agent can pause/resume tests (like PentestGPT’s persistence). We will log every action and result. A vector DB or in-memory cache can index past observations for retrieval if needed.  
- **Safety Layer:** Introduce a filter that only allows issuing whitelisted commands (no `rm` or destructive shell escapes). Use a JSON schema validator to reject any plan not matching expected format. Optionally require a second LLM check (“Is this command safe to run?”) before execution.  
- **Analysis & Dashboard:** Build a lightweight reporting interface to track the agent’s findings (discovered CVEs, accessed endpoints). This could be a simple HTML/Jupyter dashboard showing exploit attempts and results in real time.

This stack is ambitious but grounded in existing tools. It covers LLM training (PyTorch + peft), orchestration (Python, LangChain), and cyber tools (Kali toolset with RPC libraries). Using containers/VMs ensures reproducibility and isolation.

## 5. Experimental Evaluation

We will rigorously evaluate our agent vs. baselines in a **controlled lab**:

- **Sandbox Environment:** Deploy a network of vulnerable VMs (e.g., Metasploitable2, OWASP BrokenWebApps, DVWA, maybe a small Windows VM with known SMB vulns, and an IoT/SCADA simulator). Isolate them on an internal virtual network to prevent any real-world damage. All traffic logs and tools are contained.  
- **Ablation Configurations:** Test several system variants:
  1. **SLM only** (no planning loop, just single-step recommendations).  
  2. **Planner-only** (no summarizer feedback, i.e. simple prompt-chaining).  
  3. **Full Planner+Summarizer with knowledge graph**.  
  4. **Optional RL-enhanced agent** (if implemented).  
  This lets us measure how each addition (summarizer, knowledge grounding, RL) impacts performance.  
- **Metrics:**  
  - *Vulnerabilities Found:* Number and severity (e.g. CVSS) of unique exploits the agent successfully completes within a time limit.  
  - *Coverage:* Percentage of known exploitable services it discovered.  
  - *Efficiency:* Number of tool invocations or LLM calls needed per successful exploit (versus a random or human baseline).  
  - *Decision Quality:* Compare agent’s chosen action vs. a “ground truth” for each step (where known). For example, did it pick the right exploit given the scan results?  
  - *Overconfidence/Safety:* Count of obviously futile or unsafe actions prevented by the safety layer.  
  - *Adaptivity:* Ability to recover when a step fails (e.g. exploit fails, agent tries an alternative). Measure retry strategies.  
  - *Latency:* End-to-end time per session (important for practical use).  
- **Benchmark Suites:** Use the aforementioned CTF benchmarks and the custom network setup. For each, run multiple trials with random seeds. Record success rates on each scenario. The XBOW suite and HackSynth’s CTF tasks can serve as held-out validation to compare with PentestGPT/HackSynth reported performance.  
- **Comparison to Humans/Tools:** If possible, have a baseline “manual tester” (or a simple script) run the same tasks to contrast coverage and speed. This is time-consuming but provides real-world relevance.  
- **Safety Checks:** Ensure no destructive actions are executed. Optionally, include a “golden” sensor that stops any harmful tool (like an ice pick kill-switch). Our experiments will focus on finding vulnerabilities, not causing real damage.

By focusing on **measurable outcomes**, we transform the open-ended goal into a quantifiable research problem. We expect results like “Planner+Summarizer agent finds 20% more exploits than LLM-only, with 30% fewer LLM calls.” We will also transparently report failure modes (e.g. if the agent hallucinates an exploit).

## 6. Revised Roadmap & Timeline

Assuming a 10-week term (to accommodate the extra scope):

1. **Phase 1: Design & Data (Weeks 1–3)**  
   - Refine agent architecture (Planner/Summarizer, knowledge graph design).  
   - Gather datasets: scrape HTB/VulnHub, ingest CVEs, set up benchmark tasks.  
   - Preprocess data into structured dialogs for fine-tuning.  
   - *Deliverable:* Curated dataset, initial architecture design doc.

2. **Phase 2: Model Fine-Tuning (Weeks 4–5)**  
   - Set up fine-tuning with Unsloth/QLoRA on selected SLM.  
   - Train for several epochs, monitoring loss and behavior.  
   - Experiment with prompt formats (JSON output, chain-of-thought vs direct).  
   - Quantize to GGUF for fast local inference.  
   - *Deliverable:* Fine-tuned SLM model, training curves, preliminary response tests.

3. **Phase 3: Agent Integration (Weeks 6–7)**  
   - Implement the Planner/Summarizer loop using LangChain or custom code.  
   - Integrate vulnerability KB queries into reasoning.  
   - Hook up tool calls (Nmap, Gobuster, Metasploit RPC) and verify I/O parsing.  
   - Develop the safety validator (JSON schema checks, safe mode).  
   - *Deliverable:* Working prototype agent that can run a simple demo: e.g., Nmap→planned action.

4. **Phase 4: Experimentation (Weeks 8–9)**  
   - Deploy the sandbox network (using e.g. VirtualBox/VMware or Docker).  
   - Run the agent in multiple configurations (ablation variants).  
   - Collect metrics and logs for each trial.  
   - Analyze results: success rates, efficiency, error cases.  
   - Possibly iterate on weaknesses (e.g. adjust prompts, retrain with more data).  
   - *Deliverable:* Experimental results, analysis plots/tables.

5. **Phase 5: Reporting & Polishing (Week 10)**  
   - Summarize findings: highlight any counterintuitive results (e.g. “planner alone underperformed because it ignored failures”).  
   - Prepare final report and presentation focusing on the *new contributions*: the multi-module architecture, knowledge integration, and evaluation.  
   - Create a short live demo video (sanitized, offline) of the agent taking actions and explaining them.  
   - Ensure all code is documented and reproducible for submission.  
   - *Deliverable:* Final paper-style report, slides, demo.

## 7. Expected Contributions

- **Granular Agent Architecture:** Introducing a Planner/Summarizer loop with KB grounding in pentesting LLMs. This goes beyond single-turn reasoning found in baseline agents.  
- **Benchmarking & Insights:** A thorough comparison of agent variants and metrics (ablation study), providing data on *when and why* multi-stage reasoning helps. For example, we will measure if the Summarizer module significantly reduces repeated failed attempts (a hypothesis to test).  
- **Reproducible AI Pentest Toolbox:** A self-contained local framework (in code) for AI-driven penetration testing, which could be used or extended by others. Emphasis on safe, on-prem usage (no cloud APIs) adds practical value.  
- **Datasets & Knowledge Base:** Curated corpora of pentesting dialogues and a small vulnerability graph, which we can release for future research (if allowed).  
- **Critical Analysis:** Honest assessment of limitations (e.g. hallucinations, overconfidence) and recommendations. A surprise in the results (e.g. fine-tuned agent sometimes missing trivial exploits) can spark follow-up research.

By focusing on these, we aim to **surprise the committee** with depth and novelty. Instead of a “straightforward fine-tune and call tools” project, ours is an **integrated agent research** with multiple moving parts, evaluations, and real utility in security operations.

---

**Sources:** For guidance on agentic pentesting, see PentestGPT, HackSynth, and Lewis et al.’s “Let It Hack”. Industry analyses emphasize modular agents and CI/CD integration. For LLM fine-tuning in security, note that even small models can excel with domain data. All design choices above build on these insights.