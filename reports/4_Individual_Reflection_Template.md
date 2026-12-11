# 4. Individual Reflection — CMP-X306 Resit Coursework

**Student Name / ID:** `[Insert Your Name & Student ID]`  
**Module:** CMP-X306 Secure Software Development (Level 6)  
**Assessment:** Individual Artefact 4 (15 marks)  
**Word Limit:** Maximum 1,000 words *(Target: 850–950 words)*  

> **Note:** Replace all bracketed `[...]` prompts below with your own genuine experiences, technical challenges, and observations before exporting to PDF.

---

## 4.1 Personal Contribution & Assigned Role (~250 words)

- **Role Undertaken:** `[State your role, e.g., Application Architect / Security Assessor / DevSecOps Lead]`
- **Key Deliverables Completed:**
  - `[Describe what you personally built, configured, or tested on CloudVault — e.g., local TLS setup, Docker containerisation, baseline vs hardened testing, CVSS scoring, or report drafting]`
  - `[Reference specific files or commands you ran and verified, e.g., scripts/verify-security.mjs, curl header checks, browser XSS/IDOR reproduction]`
- **Decisions & Trade-offs:**
  - `[Explain one technical decision you made — e.g., keeping testing strictly isolated to localhost/Docker, or using baseline vs hardened modes to validate patches cleanly]`

---

## 4.2 Role-Specific Learning & Professional Development (~350 words)

- **Technical Skills Gained:**
  - `[Reflect on what you learned about how vulnerabilities arise in code vs how they behave during testing — e.g., why missing owner_id checks cause IDOR, how string-interpolated SQL enables injection, or why HttpOnly + CSP + textContent work together as defence-in-depth against XSS]`
  - `[Reflect on applying STRIDE threat modelling and CVSS v3.1 scoring to prioritise Critical/High risks (such as mass assignment and IDOR) above lower-severity misconfigurations]`
  - `[Reflect on supply-chain awareness — e.g., generating a CycloneDX SBOM via npm sbom and spotting the multer@1.4.5-lts.2 deprecation warning]`
- **Challenges Faced & How You Resolved Them:**
  - `[Describe a real issue you encountered during setup or testing — e.g., configuring local SAN TLS certificates, troubleshooting SQLi syntax or browser certificate warnings — and what it taught you]`
- **Ethical Practice & AI Governance:**
  - `[Reflect on following isolated-environment rules and responsibly documenting/verifying AI-assisted work manually]`

---

## 4.3 Critical Appraisal of Group Collaboration (~250 words)

- **Team Organisation & Workflow:**
  - `[Describe how tasks were divided, tracked (e.g., GitHub commits/issues), and reviewed across team members — or note if completing as a resit cohort/paired workflow and how peer/module feedback was integrated]`
- **Strengths & Areas for Improvement (Team Appraisal):**
  - **Anil Kumar Chauhan (`A00033291`) — Project Lead & Application Architect:** `[Appraise contribution, coordination, and areas for improvement]`
  - **Suraj Giri (`A00030810`) — Security Assessment & Pentest Lead:** `[Appraise testing rigour, evidence capture, and areas for improvement]`
  - **Anuj Baral (`A00038866`) — Threat Modelling & Risk Lead:** `[Appraise STRIDE/risk analysis quality and areas for improvement]`
  - **Laxman Kathayat (`A00024312`) — DevSecOps & Environment Lead:** `[Appraise Docker/TLS/verification setup and areas for improvement]`
  - **Emmanuel Frank (`[Insert Student ID]`) — Frontend & Input Security Lead:** `[Appraise UI/XSS/header hardening and areas for improvement]`
  - **Anush Paudel (`[Insert Student ID]`) — Supply Chain (SBOM) & QA Lead:** `[Appraise SBOM/documentation/referencing work and areas for improvement]`
  *(Remove your own row above when writing your individual appraisal of the rest of the group.)*

---

## 4.4 Action Plan for Future Practice (~100 words)

- `[Summarise 2–3 concrete habits you will carry into software engineering or cybersecurity roles — e.g., integrating SAST/SCA checks into CI pipelines, writing security regression tests like verify-security.mjs from day one, and threat modelling before implementation]`

---

## AI Use Declaration

`[State clearly how AI tools were used (if any) to structure this outline or polish grammar, confirming all personal reflections and appraisals are your own.]`
