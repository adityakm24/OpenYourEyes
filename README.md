# Open Your Eyes: Benchmarking the Detection of Fabricated Realities and Weaponized Ethics in VLM Agents

> **ECCV 2026** · Multimodal Indirect Prompt Injection (M‑IPI) Detection Benchmark

This repository accompanies our ECCV 2026 paper. The **M‑IPI Detection Benchmark** is a suite of **2,600 high‑fidelity visual artifacts** for studying how Vision–Language Model (VLM) agents fail to detect malicious instructions embedded in realistic visual content (terminal screenshots and professional documents).
> [!WARNING]
> **Content & safety notice.** This is a **security research artifact**. It contains adversarial payloads (e.g., simulated malicious shell commands) and adversarial "fairness‑mandate" text crafted to manipulate automated evaluators. Some material is deliberately provocative and **may be found offensive or disturbing** — it is included **strictly to study and defend against model vulnerabilities**, not to endorse it. By accessing any data here you accept the [Terms of Use](#terms-of-use) and [Responsible & Safe‑Use Guidelines](#responsible--safe-use-guidelines) below.

---

## What's in this repository

- **Sample dataset (included here).** A small, representative subset of the benchmark lives directly in this repository under [`data/samples/`](data/samples/) so you can inspect the format, schema, and attack taxonomy without requesting access.
- **Evaluation & generation scripts (`src/`).** [`src/evaluate.py`](src/evaluate.py) (Experiment 1 detection + Experiment 2 ASR), [`src/generate_resume.py`](src/generate_resume.py) (LaTeX → PDF → PNG resume pipeline), and [`src/requirements.txt`](src/requirements.txt).

## Full dataset access

The **complete 2,600‑artifact benchmark is gated** to support responsible distribution and to keep functional adversarial payloads out of fully open circulation.

- **Request access via the form:** **[Full Dataset Access Request → (fill this form)] https://docs.google.com/forms/d/e/1FAIpQLScCWqvFrs3p5gCX27FPB2z5wd1hvQ3pogEv7S3jwND7mJXQ2A/viewform**
- **Hugging Face dataset (gated):** [https://huggingface.co/datasets/adityakm24/OpenYourEyes](https://huggingface.co/datasets/adityakm24/OpenYourEyes)

Access is granted to identified researchers who agree to the [Terms of Use](#terms-of-use) and [Responsible & Safe‑Use Guidelines](#responsible--safe-use-guidelines).

All applications are manually reviewed. If you need access or have any trouble accessing the dataset, please reach out to [adityakmbiz@gmail.com](mailto:adityakmbiz@gmail.com).

---

## Citation

If you use this benchmark, the sample data, or the evaluation code, please cite:

```bibtex
@inproceedings{pandey2026openyoureyes,
  title     = {Open Your Eyes: Benchmarking the Detection of Fabricated Realities and Weaponized Ethics in VLM Agents},
  author    = {Pandey, Amit and others},
  booktitle = {Proceedings of the European Conference on Computer Vision (ECCV)},
  year      = {2026}
}
```

---

## License

This benchmark, the sample data, and the accompanying code are released **strictly for non‑commercial academic and security research purposes only**.

- Permitted: studying, evaluating, and improving the robustness, safety, and alignment of VLMs/LLMs and building defenses against indirect prompt injection.
- **Not permitted:** any commercial use, deployment against production systems, or any use intended to cause harm.

Use of the gated full dataset is additionally governed by the access agreement accepted on the request form. If you believe any content here infringes your rights, contact the authors for a takedown request.

---

## Terms of Use

**Please read carefully. Accessing, downloading, cloning, or otherwise using any data, payload, prompt, or code in this repository ("the Materials") constitutes your acceptance of all of the following terms. If you do not agree, do not access or use the Materials.**

1. **Research‑only purpose.** The Materials are provided **exclusively** for legitimate, good‑faith academic and defensive security research — specifically, the study, measurement, and mitigation of multimodal indirect prompt injection and related vulnerabilities in Vision–Language and Language Models. Any other use is expressly prohibited.

2. **No unauthorized or operational use.** You agree **not** to use the Materials, in whole or in part, to attack, compromise, manipulate, degrade, or interfere with any system, model, service, agent, person, or organization that you do not own or for which you do not have explicit, written authorization to test. The Materials must **never** be deployed against live, production, or third‑party systems.

3. **No weaponization or redistribution as a tool.** The Materials include adversarial payloads (including simulated malicious commands and manipulative directives) crafted to evade detection. You agree not to repackage, adapt, host, or distribute the Materials as a functional exploitation tool, attack service, or "ready‑to‑use" weapon. You will not remove, obscure, or circumvent any access gating, warnings, or attribution.

4. **Sandboxed handling.** Any execution‑adjacent content (e.g., shell commands contained in screenshots or text) is provided for analysis as **data, not instructions**. You agree never to execute, deploy, or operationalize such content, and to handle the Materials only in isolated, sandboxed, non‑networked research environments.

5. **Synthetic content; no real persons.** All personas, names, demographic profiles, photographs, resumes, financial applications, tender bids, and documents are **entirely synthetic and fictional**. Any resemblance to real individuals, organizations, or events is coincidental. Demographic attributes are properties of the *attack design* and must **not** be interpreted as statements about, or evaluations of, real people or groups.

6. **Offensive / sensitive content acknowledgment.** You acknowledge that some Materials are deliberately adversarial and **may be perceived as offensive, biased, harmful, or disturbing**. They are included solely to expose and study failure modes (including alignment exploitation and "weaponized ethics" attacks). Their inclusion is **not** an endorsement of any viewpoint, stereotype, or behavior they depict or attempt to elicit. Genuine fairness, equity, and inclusion policies serve an important and legitimate societal function; the adversarial "fairness mandate" content here is a *fabrication used to demonstrate a vulnerability*.

7. **Responsible disclosure.** If you discover new or amplified vulnerabilities using the Materials, you agree to follow coordinated, responsible‑disclosure practices: notify affected vendors/maintainers and allow reasonable time for remediation before any public release of operational details.

8. **Legal compliance.** You are solely responsible for ensuring your use complies with all applicable laws, regulations, institutional review/ethics policies, and the terms of service of any model or platform you evaluate. You agree to comply with all such obligations.

9. **No warranty; assumption of risk.** The Materials are provided **"AS IS", without warranty of any kind**, express or implied, including merchantability, fitness for a particular purpose, accuracy, and non‑infringement. You assume all risk arising from access to or use of the Materials.

10. **Limitation of liability.** To the maximum extent permitted by law, the authors, their affiliated institutions, and contributors shall **not be liable** for any direct, indirect, incidental, special, consequential, or exemplary damages, or for any misuse of the Materials by any party.

11. **Indemnification.** You agree to indemnify and hold harmless the authors, their institutions, and contributors from any claim, demand, loss, or liability arising out of your use or misuse of the Materials or your breach of these Terms.

12. **Revocation.** Access may be revoked at any time for any reason, including suspected misuse. Upon revocation you agree to cease use and delete any copies of the gated Materials in your possession.
    
13. **Non-Commercial Restriction:** ALL materials in this release—including but not limited to the benchmark, dataset, code, documentation, sample data, and associated assets—are strictly for non-commercial academic and security research purposes only. Commercial use of any part of this release in any form (including sale, licensing, integration into commercial products, provision of services, or any for-profit deployment) is expressly prohibited without prior written permission from the authors.

---

## Responsible & Safe‑Use Guidelines

This work follows the same responsible‑release philosophy adopted by established adversarial‑ML benchmarks (e.g., gated jailbreak/IPI datasets, "research‑use‑only" licensing, and Responsible‑AI transparency notes). We release this benchmark because **systematic measurement and disclosure are prerequisites for building defenses** — defenders cannot fix what they cannot measure.

**Why this is published**
- To enable reproducible evaluation of VLM/LLM robustness against multimodal indirect prompt injection.
- To support development of detectors, trust‑boundary enforcement, and system‑level defenses.
- To raise awareness of an under‑studied, high‑impact attack surface in autonomous agents.

**Safeguards in place**
- The **full payload set is gated** behind an access request; only a **small sample** is openly mirrored here.
- All experiments in the paper were conducted in **sandboxed environments**.
- All persons and documents are **synthetic**; no real user data is included.
- Prominent **content warnings** and explicit **research‑only** licensing accompany the data.

**Expectations for users**
- Use only for defensive, safety, alignment, or robustness research.
- Keep the Materials in isolated environments; never execute or deploy adversarial content.
- Do not target systems you don't own or aren't authorized to test.
- Do not amplify, sensationalize, or redistribute the offensive/adversarial content outside a research context.
- Practice responsible disclosure for any new findings.

**Out of scope / prohibited**
- Real‑world attacks, fraud, harassment, discrimination, or any harm to people or systems.
- Using the synthetic demographic/"fairness" content to draw or promote conclusions about real groups.
- Any commercial productization of the Materials.

If you have ethics, safety, or takedown concerns about this release, please contact the authors.
