# Detector Tuning Guide

SecWatch ships with a baseline detector set (`config/detectors.yaml`). Adjust it to reflect the traffic profile and risk appetite of each environment before rollout.

## Key Parameters

- **pattern** – Regular expression applied to the specified `field` (defaults to the HTTP request line). Use the `field` key to point at `user_agent`, `referrer`, etc.
- **threshold** – Number of matching events within the time window required to trigger an alert.
- **window_seconds** – Rolling time period for counting matches. Increase in high-traffic environments to limit noise.
- **cooldown_seconds** – Suppresses repeated alerts from the same IP after a rule fires. Set to 0/omit when you need every match.
- **severity** – Used for downstream prioritisation (Slack formatting, ticketing).
- **field** – Optional; target another attribute from parsed logs (e.g., `user_agent`).

## Tuning Workflow

1. **Baseline normal traffic** – Review existing web logs to understand typical request rates, error bursts, and noise sources (e.g., health checks).
2. **Adjust thresholds** – Start conservative (higher thresholds/longer windows) then tighten once you quantify false-positive rates.
3. **Enable/disable rules** – Comment out rules that do not apply (e.g., WordPress brute force on environments without WP) to avoid unnecessary processing.
4. **Add environment-specific rules** – Examples:
   - Internal apps: detect unexpected IP ranges or SSO endpoints.
   - APIs: match unusual HTTP methods or malformed JSON payloads.
   - Static sites: focus on path traversal and reconnaissance.
5. **Simulate attacks** – Replay representative malicious requests against a staging host and confirm incidents are generated. Update unit tests (`tests/test_detectors.py`) for new rules where practical.
6. **Review alert volume** – After deployment, track incident counts per rule and refine thresholds/cooldowns weekly.

## Testing Changes

- Use `python -m pytest` to ensure detector logic works with new rule structures.
- For ad-hoc verification, run the agent in dry-run mode and tail logs while replaying sample payloads:
  ```bash
  python -m secwatch.main --config ./config/secwatch.yaml.example
  ```
  (Set ban/notification commands to no-op scripts when testing.)

## Maintenance Tips

- Keep regex patterns readable; prefer grouped alternatives over long greedy expressions.
- Document rationale for custom rules directly in the YAML file via comments.
- Periodically sync detector configs across environments using configuration management and track changes in version control.
