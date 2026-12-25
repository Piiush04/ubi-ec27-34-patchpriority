# Decision & learning notes


- Day 1: pgvector/pgvector:pg16 image so Postgres has vector search built in (one DB for relational data and embeddings).

Designed ER diagram using patch_plan_items join table, priority SLAs (3/7/30/90 days), agent_runs trace linkage, and audit_log traceability.

Added 3 ADRs covering PostgreSQL+pgvector unified storage, local Ollama/sentence-transformers defaults, and draft-only agent with CAB approval + audit log.

Finalized PostgreSQL + pgvector schema in infra/init.sql with constraints, indexes, patch_plan_items, and 384-dim embeddings column.

Added docs/PLAN.md tracking all 7 phases and AC-01..AC-14 plus baseline README.md.

Bilkul bhai! ❤️ Phase 2 mein humne kaafi substantial engineering work kiya hai. Main tumhe complete summary de raha hoon, jise tum apne **Technical Runbook, project documentation aur interview explanation** mein use kar sakte ho.

# **PatchPriority — Phase 2 Complete Technical Summary**

51/51 tests passed

Live ingestion successful

Database persistence verified

## **1. Phase 2 ka objective**

Phase 2 ka main objective tha ek automated vulnerability data pipeline banana jo:

1. NVD se real-world CVE vulnerability data fetch kare.
2. CISA KEV se actively exploited vulnerabilities fetch kare.
3. Synthetic assets aur findings generate kare.
4. Raw data ko Bronze layer mein store kare.
5. Data clean aur normalize karke Silver layer prepare kare.
6. Risk scores calculate karke Gold layer mein persist kare.
7. Data quality checks execute kare.
8. PostgreSQL mein reliable aur repeatable data loading support kare.

## **2. Technology stack**

| Technology     | Purpose                              |
| -------------- | ------------------------------------ |
| Python 3.12.6  | Pipeline development                 |
| NVD API 2.0    | CVE ingestion                        |
| CISA KEV       | Exploited vulnerability intelligence |
| PostgreSQL 16  | Data storage                         |
| pgvector       | Vector storage support               |
| psycopg        | PostgreSQL connectivity              |
| pytest         | Automated testing                    |
| Docker Compose | Database environment                 |
| JSON           | Bronze data persistence              |

## **3. NVD API 2.0 ingestion**

**File:** `pipelines/ingest_nvd_kev.py`

NVD API 2.0 se approximately last two years ka vulnerability data fetch kiya.

Important implementation details:

| Configuration          | Value                   |
| ---------------------- | ----------------------- |
| API                    | NVD CVE API 2.0         |
| Date range             | 2 years                 |
| Results per page       | 2,000                   |
| Request timeout        | 60 seconds              |
| Public API delay       | Minimum 6 seconds       |
| Maximum retry attempts | 3                       |
| Retry backoff          | 5 and 10 seconds        |
| Retryable HTTP errors  | 429, 500, 502, 503, 504 |

**Challenges handled:**

- HTTP 429 rate limiting.
- HTTP 5xx server errors.
- Request timeout.
- Chunked encoding errors.
- Interrupted HTTP responses.
- Retry-After header handling.
- NVD API pagination.

NVD data ko 7-day date windows mein fetch kiya, taaki large date-range requests manageable rahen.

API key available nahi thi, isliye public API ke liye 6-second delay maintain kiya.

## **4. CISA KEV ingestion**

CISA KEV catalog se known exploited vulnerabilities fetch ki.

**Important processing:**

- Raw KEV JSON download.
- Individual vulnerability records normalize kiye.
- CVE IDs match kiye NVD dataset ke saath.
- Date fields ko Python date objects mein convert kiya.
- Sirf matching NVD CVEs ke KEV records database mein load kiye.

Final pipeline output:

# **490**

**KEV records loaded**

After matching KEV records with ingested NVD CVEs.

## **5. Bronze, Silver and Gold architecture**

Ye Phase 2 ka core data engineering component tha.

BRONZE

**Raw data ingestion**

- Original NVD JSON
- Original CISA KEV JSON
- Raw data persistence
- Source data preservation

SILVER

**Cleaning and normalization**

- CVE normalization
- KEV normalization
- Timestamp parsing
- CPE extraction
- Duplicate handling
- Data validation

GOLD

**Risk intelligence**

- Risk score calculation
- Risk classification
- SLA assignment
- PostgreSQL persistence

**Relevant file:** `pipelines/bronze_silver_gold.py`

### **Bronze layer files**

Location: `data/bronze/raw/`

| File                  | Purpose                     |
| --------------------- | --------------------------- |
| `nvd_cves.json`       | Actual two-year NVD dataset |
| `cisa_kev.json`       | Actual CISA KEV catalog     |
| `nvd_test_7days.json` | Earlier test dataset        |
| `kev_test.json`       | Earlier KEV test dataset    |

The full NVD raw file is approximately 1.24 GB.

### **Silver layer processing**

Implemented:

- `normalize_nvd_cve()`
- `normalize_kev_record()`
- `parse_timestamp()`
- `extract_cpe_from_node()`
- `extract_cpe_products()`
- `prepare_synthetic_data()`

Important data handling:

- Normalize NVD CVE fields.
- Handle missing timestamps.
- Convert timezone-naive timestamps to UTC.
- Extract CPEs from nested and parent nodes.
- Remove duplicate records.
- Validate CVSS values.
- Validate finding references and statuses.

## **6. Synthetic data generation**

**File:** `pipelines/synthetic_data.py`

Real vulnerability intelligence ke saath synthetic enterprise environment create kiya.

| Entity   | Generated |
| -------- | --------- |
| Assets   | 500       |
| Findings | 10,000    |

Generator mein deterministic random seed use kiya, default `42`.

### **Asset data**

Synthetic assets mein different criticality levels aur asset properties generate hote hain.

Examples:

- Critical infrastructure
- High-priority systems
- Medium-priority systems
- Low-priority systems

### **Findings data**

Findings represent vulnerabilities detected on enterprise assets.

Important fields:

- `finding_id`
- `cve_id`
- `asset_id`
- `status`
- `detected_at`
- `sla_due_at`

Generator `itertools.product()` se possible CVE-asset combinations banata hai aur `random.sample()` se unique combinations select karta hai.

Isse ek generation ke andar duplicate CVE-asset pairs avoid hote hain.

## **7. Risk scoring engine**

**File:** `pipelines/risk_score.py`

Risk scoring engine vulnerability priority calculate karta hai.

### **Risk score formula**

| Component         | Maximum points |
| ----------------- | -------------- |
| CVSS score        | 50             |
| KEV status        | 25             |
| Asset criticality | 15             |
| Exposure          | 10             |
| **Total**         | **100**        |

Asset criticality points:

| Criticality | Points |
| ----------- | ------ |
| Critical    | 15     |
| High        | 10     |
| Medium      | 5      |
| Low         | 2      |

### **Risk classification**

| Score    | Risk tier |
| -------- | --------- |
| 80–100   | Critical  |
| 60–79    | High      |
| 35–59    | Medium    |
| Below 35 | Low       |

### **SLA mapping**

User-approved SLA configuration:

| Risk tier | Remediation SLA |
| --------- | --------------- |
| Critical  | 3 days          |
| High      | 7 days          |
| Medium    | 30 days         |
| Low       | 90 days         |

Additional validations implemented:

- CVSS range 0–10.
- Reject Boolean CVSS values.
- Handle missing CVSS.
- Reject NaN and infinite values.
- KEV vulnerabilities receive additional priority.

## **8. Data quality checks**

Pipeline mein seven quality checks implemented hain.

| # | Quality check              |
| - | -------------------------- |
| 1 | CVE ID uniqueness          |
| 2 | CVSS score validity        |
| 3 | Description completeness   |
| 4 | KEV reference validity     |
| 5 | Asset criticality validity |
| 6 | Finding reference validity |
| 7 | Finding status validity    |

Agar quality check fail hota hai, pipeline database loading se pehle error raise karti hai.

Each successful run saves seven quality-check records.

## **9. PostgreSQL database integration**

**Files:** `infra/init.sql`, `pipelines/bronze_silver_gold.py`

Database PostgreSQL 16 with pgvector extension par configured hai.

Important tables:

| Table              | Purpose                         |
| ------------------ | ------------------------------- |
| `cves`             | CVE vulnerability records       |
| `kev`              | Known exploited vulnerabilities |
| `assets`           | Enterprise assets               |
| `findings`         | Asset vulnerability findings    |
| `risk_scores`      | Calculated risk scores          |
| `quality_checks`   | Pipeline quality results        |
| `users`            | User accounts                   |
| `agent_runs`       | Agent execution tracking        |
| `patch_plans`      | Remediation plans               |
| `patch_plan_items` | Findings associated with plans  |
| `audit_log`        | Audit history                   |
| `embeddings`       | Vector representations          |

### **Database loading**

Implemented loading functions:

- `load_cves()`
- `load_assets()`
- `load_findings()`
- `load_kev()`
- `load_risk_scores()`
- `save_quality_checks()`
- `load_prepared_data()`

Entity loaders use PostgreSQL `ON CONFLICT` upserts.

Database loading is performed inside a transaction using the connection context manager.

### **Important issue resolved: duplicate findings**

Initially, two pipeline runs caused this error:

`UniqueViolation: findings_cve_id_asset_id_key`

Reason:

- Findings had a unique constraint on `(cve_id, asset_id)`.
- Old and new datasets could contain overlapping CVE-asset combinations.
- `ON CONFLICT (finding_id)` did not handle this separate constraint.

**Solution implemented:**

Added optional `replace_findings` parameter to `load_prepared_data()`.

When enabled:

1. Check whether patch-plan items exist.
2. Reject replacement if patch-plan items exist.
3. Delete existing findings.
4. PostgreSQL cascade deletes associated risk scores.
5. Load new findings and regenerate risk scores.

This replacement happens inside the database transaction.

Also added CLI flag `--replace-findings`.

## **10. CLI implementation**

**File:** `pipelines/run.py`

The pipeline supports:

| Argument             | Purpose                   |
| -------------------- | ------------------------- |
| `--seed`             | Random seed               |
| `--cves-count`       | Synthetic CVE count       |
| `--assets-count`     | Asset count               |
| `--findings-count`   | Finding count             |
| `--years`            | NVD date range            |
| `--skip-nvd`         | Run synthetic pipeline    |
| `--use-saved-raw`    | Load existing raw JSON    |
| `--replace-findings` | Replace existing findings |
| `--nvd-raw-file`     | Custom NVD JSON path      |
| `--kev-raw-file`     | Custom KEV JSON path      |
| `--nvd-delay`        | NVD request delay         |
| `--output-dir`       | Synthetic data output     |

### **Important execution commands**

**A. Run live NVD and KEV ingestion**

```
python -m pipelines.run --years 2 --nvd-delay 6 --assets-count 500 --findings-count 10000
```

**B. Reuse previously downloaded two-year dataset**

```
python -m pipelines.run --use-saved-raw --replace-findings --nvd-raw-file data/bronze/raw/nvd_cves.json --kev-raw-file data/bronze/raw/cisa_kev.json --assets-count 500 --findings-count 10000
```

**C. Run synthetic-only pipeline**

```
python -m pipelines.run --skip-nvd
```

**D. Run pipeline tests**

```
python -m pytest tests/pipelines/ -q
```

## **11. Testing and validation**

**Pipeline test suite**

PASS

# **51 / 51**

Final test execution · 1.58 seconds

Command:

```
python -m pytest tests/pipelines/ -q
```

Test coverage included:

- NVD ingestion and retry handling.
- KEV normalization.
- CVE normalization.
- Timestamp parsing.
- CPE extraction.
- Duplicate handling.
- Synthetic data generation.
- Risk scoring.
- Data quality validation.
- Database loading logic.

## **12. Actual final execution results**

Two-year NVD dataset successfully processed using previously downloaded raw files.

Successful pipeline output:

```
{    'cves_loaded': 176207,    'kev_loaded': 490,    'assets_loaded': 500,    'findings_loaded': 10000,    'risk_scores_loaded': 10000,    'quality_checks_saved': 7}
```

### **Final PostgreSQL counts**

## **Database verification**

# **176,465**

CVE records

# **490**

KEV records

# **500**

Assets

# **10,000**

Findings

# **10,000**

Risk scores

# **35**

Quality checks

**Important documentation note:** The database has 176,465 CVEs, while the latest NVD run loaded 176,207. The difference of 258 is due to records retained by the upsert strategy from earlier data. One identified synthetic CVE was removed, but the remaining 258 have not yet been individually audited. Don't describe all 176,465 as verified NVD-only records.

The CVE publication range was initially observed as 20 December 2024 to 20 December 2026; the oldest record was subsequently identified as synthetic and deleted.

### **Rerun verification**

The same saved-data pipeline was executed twice successfully.

Database counts remained stable:

- CVEs: 176,465
- KEV: 490
- Assets: 500
- Findings: 10,000
- Risk scores: 10,000

Quality checks increased from 28 to 35 because each run stores a new set of seven checks.

This verifies stable counts for the replacement workflow. Strict idempotency of every record and normal runs without `--replace-findings` have not yet been independently established.

# **13. Technical runbook: suggested documentation structure**

For your final engineering submission, I'd organize the Phase 2 runbook like this:

| Section               | What to document                             |
| --------------------- | -------------------------------------------- |
| 1. Overview           | Pipeline purpose and architecture            |
| 2. Prerequisites      | Python, Docker, PostgreSQL                   |
| 3. Environment setup  | `.env`, database URL, API key                |
| 4. Data sources       | NVD API 2.0 and CISA KEV                     |
| 5. Ingestion          | Pagination, rate limiting, retries           |
| 6. Bronze layer       | Raw JSON storage                             |
| 7. Silver layer       | Normalization and cleaning                   |
| 8. Gold layer         | Risk scoring and SLA                         |
| 9. Data quality       | Seven validation checks                      |
| 10. Database          | Schema and loading strategy                  |
| 11. Execution         | CLI commands                                 |
| 12. Failure recovery  | Retry and replacement behaviour              |
| 13. Testing           | pytest commands and results                  |
| 14. Validation        | Final database counts                        |
| 15. Known limitations | Retained CVE records and idempotency caveats |

## **14. Interview explanation**

If the interviewer asks, *"What did you implement in Phase 2?"*, you can explain it naturally:

> In Phase 2, I built a vulnerability data engineering pipeline using Python and PostgreSQL.
>
> I integrated NVD API 2.0 to ingest approximately two years of CVE data and integrated CISA KEV to identify actively exploited vulnerabilities.
>
> I implemented a Bronze-Silver-Gold architecture where raw data is persisted, normalized and validated, and then used to generate vulnerability risk scores.
>
> I also created a synthetic enterprise environment with 500 assets and 10,000 vulnerability findings.
>
> The risk engine considers CVSS, KEV status, asset criticality and exposure, and assigns remediation SLAs based on risk severity.
>
> Finally, I implemented seven data quality checks, PostgreSQL upserts, transactional finding replacement and automated tests. All 51 pipeline tests passed.

## **My recommendation before Phase 3**

There are only two small documentation/engineering caveats worth keeping on your checklist:

1. Audit the 258 retained CVE records so the database's provenance is clear.
2. Add a dedicated idempotency test for repeated pipeline runs, rather than relying only on stable row counts.

Everything else above is a useful record of what we actually implemented and verified.

**Bhai, save this as your Phase 2 master summary.** It will give us a solid foundation for the technical runbook and the Phase 3 backend documentation.