# Upgrade scan

Runs the Drupal [Upgrade Status](https://www.drupal.org/project/upgrade_status)
scan in your own CI pipeline and sends the result to
[Sentinel](https://sentinelconnector.io). Upgrade Status never needs to be on
production.

- Runs inside your own site image, beside a copy of your database.
- Adds Upgrade Status for that run only, never changes your locked package
  versions, and puts everything back at the end. Nothing is committed.
- Sends counts only: never project names, file paths, messages or database
  content.
- Does nothing unless `SENTINEL_UPGRADE_SCAN` is set.
- With no database it stops without failing your pipeline, and Sentinel shows
  why.

Files: [`action.yml`](action.yml) (GitHub Actions), [`gitlab.yml`](gitlab.yml)
(GitLab CI template), [`scan.sh`](scan.sh) (the script both run),
[`examples/`](examples) and an [AI prompt](prompts/add-upgrade-scan.md) that adds
the job to your repository.

## What you need

- The [Sentinel Connector](https://www.drupal.org/project/sentinel_connector)
  module, version **1.6.0 or later**, enabled on the site.
- An image of your site with PHP, Composer, Drush, `bash` and `curl`.
- A copy of your database the job can reach. Use a sanitised copy that is
  thrown away after the job.
- The site's UUID and a scan key, from the site page in Sentinel. The key is
  shown once. Store it as a secret.

The scan key can only send scan results for its own site. It cannot read
anything, and it cannot change the site's modules in Sentinel.

## GitHub Actions

See [`examples/github-workflow.yml`](examples/github-workflow.yml):

```yaml
- uses: truecms/sentinel-actions/upgrade-scan@v1.1.0
  with:
    site-uuid: 00000000-0000-0000-0000-000000000000
    scan-key: ${{ secrets.SENTINEL_SCAN_KEY }}
```

| Input | Required | Meaning |
|---|---|---|
| `site-uuid` | yes | The site's UUID in Sentinel. |
| `scan-key` | yes | The scan key, from a secret. |
| `api-url` | no | Sentinel API base URL, `https://` (plain `http://` only for localhost). Empty: the connector's setting, else production. |
| `working-directory` | no | Where to start. Default: `.` If Drush is not found there, the `drush` on the image's PATH is used, and the Composer root is found from Drupal. |
| `drush` | no | The Drush command. Default: `vendor/bin/drush`, else `drush`. |
| `upgrade-status-constraint` | no | Composer constraint for Upgrade Status, such as `^4.3`. The action checks the constraint and connector compatibility before scanning. |

If your image keeps the site somewhere else (for example `/app`), set
`working-directory: /app`. The checkout step is only needed when your image
does not already hold the site.

GitHub turns off scheduled workflows in public repositories after 60 days with
no activity. Sentinel marks the result out of date when that happens.

## GitLab CI

See [`examples/gitlab-ci.yml`](examples/gitlab-ci.yml):

```yaml
include:
  - remote: https://raw.githubusercontent.com/truecms/sentinel-actions/v1.1.0/upgrade-scan/gitlab.yml
```

Then override the `sentinel-upgrade-scan` job with your image, database
service and variables. The template downloads `scan.sh` from the same release
and checks its SHA-256 before it runs.

## Settings

The script reads these environment variables. The GitHub action sets them from
its inputs.

| Variable | Meaning |
|---|---|
| `SENTINEL_UPGRADE_SCAN` | The on or off switch: `true`, `1`, `yes` or `on` runs the scan; empty, `false`, `0`, `no` or `off` skips it and the job passes. Any other value fails the job. In GitHub, set it as a repository, organisation or environment variable and pass it to the action's `enabled` input; in GitLab, set it as a CI/CD variable or on the pipeline schedule. |
| `SENTINEL_SITE_UUID` | The site's UUID in Sentinel. |
| `SENTINEL_SCAN_KEY` | The scan key. Never printed. |
| `SENTINEL_API_URL` | Optional API base URL, with no path. |
| `SENTINEL_PROJECT_DIR` | Optional start folder. |
| `SENTINEL_DRUSH` | Optional Drush command. |
| `SENTINEL_UPGRADE_STATUS_CONSTRAINT` | Optional Composer constraint for Upgrade Status. Set this directly in GitLab CI or use the GitHub Actions input. |

The action defaults to Upgrade Status 4.3 or later in the 4.x series.
It allows 5.x when the installed connector recognises the `requirements`
result category added in Upgrade Status 5. An installed or locked version
must match the connector's supported versions and any explicit constraint.
The scan fails before changing the installed packages if the locked version
is incompatible.

Without `SENTINEL_API_URL`, results and problems go to the API URL the
connector is set to use. If that setting is not valid, the job fails and sends
nothing. With `SENTINEL_API_URL`, the connector must send to the same URL, or
the job fails. With no database the connector cannot be asked, so a missing
database is reported to `SENTINEL_API_URL`, else production: set it if your
site uses another Sentinel. If your `settings.php` sets the connector's Site
UUID, keep it the same as `SENTINEL_SITE_UUID`.

## What it does

1. `SENTINEL_UPGRADE_SCAN` is not set or is off: it does nothing and exits 0.
2. Drush does not run, or cannot find the site: it fails, because the job is
   set up wrong. Drupal has no working database: it tells Sentinel
   `no_database` and exits 0 (or fails if Sentinel could not be told).
3. The connector is missing, disabled or older than 1.6.0: it tells Sentinel
   `connector_outdated` and fails.
4. Upgrade Status is missing: it adds it with Composer for this run, then
   enables it. It never changes the versions your lock file holds: if Upgrade
   Status cannot be added without that, it tells Sentinel `install_failed` and
   fails.
5. It runs `drush upgrade_status:analyze --all --ignore-contrib`: only your
   custom code is scanned, because contributed projects are judged from their
   releases. Exit code 3 means the scan
   found problems, which is a good scan. Any other failure tells Sentinel
   `scan_failed` and fails.
6. It runs `drush sentinel_connector:upgrade-status --scan-report`, which sends
   the counts. A custom project with no good scan from this run tells Sentinel
   `scan_failed`.
7. It uninstalls the modules it turned on, puts `composer.json` and
   `composer.lock` back as they were, and reinstalls the packages from the
   restored lock file if it had added any. If it cannot list the enabled
   modules before starting, it turns nothing on and fails.

If the scan route is closed on Sentinel, it logs one line and exits 0.

Network use: Composer sources, Drupal.org release data and the Sentinel API.
