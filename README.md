# scorecard-pilot

A small pilot built to explore inherited supply chain risk using OpenSSF Scorecard.

## Do projects with good Scorecard scores still inherit risk from weak or vulnerable dependencies?

## Why
I noticed that Requests scored well for code review, while some of its own dependencies scored much lower. I wanted to know whether that was unusual, or whether well-scored projects often rely on weaker ones.

## Method
- Selected 20 popular Python libraries and frameworks with dependencies
- Used the deps.dev API to retrieve each package's full dependency tree (direct and indirect) and Scorecard results where available
- Collected data on 14 December 2026 using `dependency_pilot.py`; raw results are in `results.csv`
- Thresholds (my own choice): 7 or higher = well-scored, below 5 = weak

## Results
- **Size:** 161 dependency links, 128 unique packages, 102 with Scorecard data
- **Common gaps:** the checks most often scoring 0 were CII-Best-Practices (92%), SAST (68%), Branch-Protection (58% of projects where it ran), Fuzzing (53%) and Pinned-Dependencies (53%)
- **Hidden risk:** 82 of 121 scored dependency links (68%) pointed to a dependency with a lower overall score than the package using it. 5 of the 11 well-scored root packages depend, directly or indirectly, on at least one weak project.
- **Shared weak points:** `python-dateutil` (overall 4.4, Code-Review 1) is a dependency of `boto3`, `pandas`, `matplotlib` and `celery`

## What I take from it
In this sample, the answer is often yes: well-scored packages regularly depend on lower-scored projects, and some weak projects, such as `python-dateutil`, sit underneath several popular packages at once. Improving a few shared projects like this could reduce risk for many others.

The pilot also showed that a single score needs context. `boto3` scored 0 for Code-Review, yet a recent change I checked by hand (PR #4887) was approved by a reviewer. Its release commits are pushed directly by an automation account without a [bot] label, which Scorecard may count as unreviewed human changes.

## Limitations
- 20 packages in one ecosystem is a pilot, not a representative sample
- 20% of packages (26 of 128) had no Scorecard data, including `fastapi` and `httpx`
- Shared dependencies are counted once per package that uses them
- Some low counts come from one family of packages (e.g. `sphinx`'s six `sphinxcontrib-` packages from the same team)
- A low score reflects weaker practices, not a known vulnerability
- Public scans can't read some Branch-Protection settings, so real protection may differ from the score
- Scores change weekly, and different sources (`deps.dev` vs `scorecard.dev`) can reflect scans from different dates

## Next steps
- Repeat the analysis for another ecosystem, such as npm, to compare common gaps
- Add known vulnerability data from OSV, not just Scorecard practices
- Test how the results change with different thresholds, or by weighting checks by risk
