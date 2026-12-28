# Corelight

[Corelight](https://corelight.com/) provides network detection and response (NDR) solutions that enhance visibility, threat detection, and incident response by leveraging open-source technologies like Zeek. Its platform integrates with existing security tools to deliver high-fidelity network data, helping organizations detect and respond to threats more effectively across both on-premises and cloud environments.

This integration ships the Elastic Common Schema (ECS) ingest pipelines, index templates, ILM policies, and curated dashboards that turn Corelight sensor output into normalized, searchable security data in Elasticsearch.

## How it works

Unlike most integrations, Corelight does **not** use Elastic Agent to collect data. Instead, the Corelight sensor pushes logs **directly to Elasticsearch** using its built-in *Export to Elastic* feature. This integration provides the server-side assets that receive, parse, and visualize that data:

- **Ingest pipelines** that map raw Corelight/Zeek JSON logs to ECS.
- **Index templates and ILM policies** that control mappings and retention for each data stream.
- **Dashboards and saved searches** for investigating the data.

Incoming events are routed by log type into `logs-corelight.<dataset>-<namespace>` data streams (for example `logs-corelight.conn-default`).

## Compatibility

- This integration is aligned with the [Corelight ECS Templates](https://github.com/corelight/ecs-templates) and [ecs-mapping](https://github.com/corelight/ecs-mapping) projects and maps data to **ECS version 8.11.0**.
- It requires **Elastic Stack 8.16.0 or later** (including 9.x), as declared by the integration's Kibana compatibility conditions.
- It works with Corelight sensors that support the **Export to Elastic** feature (in the Corelight sensor's web interface, under **Sensor → Export → Export to Elastic**).

## What data does this integration collect?

Corelight sensors export network logs that are parsed into the following data streams:

| Data stream | Description |
|---|---|
| `conn` | Connection (flow) events. |
| `dns` | DNS query and response events. |
| `files` | File analysis events. |
| `http` | HTTP transaction events. |
| `ssl` | SSL/TLS session events. |
| `x509` | x509 certificate events. |
| `smb` | SMB protocol events. |
| `smtp` | SMTP (email) events. |
| `suricata_corelight` | Suricata IDS alert events. |
| `weird` | Zeek "weird" (protocol anomaly) events. |
| `syslog` | Syslog events forwarded through the sensor. |
| `various` | Less common protocol logs (notice, intel, RDP, SSH, VPN, software, and similar). |
| `system` | Sensor system, IAM, and netcontrol audit events. |
| `metric` | Sensor metric and statistics events (capture loss, CPU, memory, and similar). |
| `unknown` | Log types that do not match a known parser. |
| `parse_failures` | Events that could not be parsed, captured for troubleshooting. |

This integration also installs the following dashboards:

- Anomaly Detection
- Asset Classification
- AWS VPC Flow
- Connections
- Corelight Suricata IDS Alert Overview
- DNS
- Files
- HTTP
- Intel
- IP Interrogation
- Log Hunting
- Name Resolution Insights
- Network Performance Anomalies
- Notices
- RDP Inferences Overview
- Remote Activity Insights
- SSH Inferences Overview
- SSL and x509
- Secure Channel Insights
- Security Posture
- Software
- VPN Insights

## What do I need to use this integration?

- A **Corelight sensor** with the *Export to Elastic* feature.
- Network access from the sensor to your Elasticsearch endpoint, and Elasticsearch credentials for the sensor to authenticate with.
- Permission to install or upgrade the Corelight integration assets in Kibana.

Starting with version 2.0.0, the integration includes the ingest pipelines, index and component templates, ILM policies, and dashboards. You don't need Elastic Agent or the standalone Corelight Python installation scripts.

## Setup

### 1. Install the Corelight assets in Kibana

1. In Kibana, go to **Management → Integrations** and search for **Corelight**.
2. Open the integration and select **Settings → Install Corelight assets**. If you already have an earlier version, review [Upgrading to 2.0.0](#upgrading-to-200-breaking-changes) before upgrading.
3. Open **Assets** to review the installed dashboards.

Fleet manages the packaged Elasticsearch assets on install and upgrade. Use Kibana to update the integration instead of running the standalone scripts.

### 2. Export data from Corelight to Elastic

Once the ECS mappings are in place, configure Elasticsearch in Corelight sensor's web interface, **Sensor → Export → Export to Elastic**. It requires the following parameters:

- **Server:** The HTTP or HTTPS URL (including the port).
- **Prefix:** The Elasticsearch index, alias, and template prefix (for example `logs-corelight-*`).
- **Username:** The username to authenticate to Elasticsearch.
- **Password:** The password to authenticate to Elasticsearch.
- **Zeek logs to exclude:** Logs that you don't want to export to Elasticsearch. If blank, the sensor exports all log types.
- **Elasticsearch log filter:** Logs to exclude using the Corelight Filtering Language.

### 3. Verify ingestion

In Kibana **Discover**, search a data view that matches `logs-corelight.*` for recent events from your sensor. Check `observer.hostname`, `event.dataset`, and `data_stream.dataset`. For example, a connection event should have `event.dataset: conn` and `data_stream.dataset: corelight.conn`.

### 4. (Optional) Enable case-insensitive search on `.security` sub-fields

The original `corelight/ecs-templates` mappings add a `.security` `text` sub-field to about 208 protocol fields, analyzed with a custom `es_stk_analyzer`, so you can search those fields case-insensitively using `<field>.security`. Fleet packages can only ship `pattern` analyzers, so this custom analyzer is not included in the integration. If you rely on `.security` search, add it yourself through the user-managed `@custom` component templates, which Fleet composes into every Corelight index template and preserves across upgrades.

Apply the following component template to each protocol data stream's `@custom` template: `logs-corelight.conn@custom`, `logs-corelight.dns@custom`, `logs-corelight.files@custom`, `logs-corelight.http@custom`, `logs-corelight.smb@custom`, `logs-corelight.smtp@custom`, `logs-corelight.ssl@custom`, `logs-corelight.suricata_corelight@custom`, `logs-corelight.syslog@custom`, `logs-corelight.various@custom`, `logs-corelight.weird@custom`, `logs-corelight.x509@custom`, and `logs-corelight.log@custom`.

The analyzer is defined once in the template settings:

```json
{
  "template": {
    "settings": {
      "index": {
        "analysis": {
          "analyzer": {
            "es_stk_analyzer": {
              "type": "custom",
              "tokenizer": "keyword",
              "char_filter": ["whitespace_no_way"],
              "filter": ["trim", "lowercase", "max_token_truncate"]
            }
          },
          "char_filter": {
            "whitespace_no_way": {
              "type": "pattern_replace",
              "pattern": "(\\s)+",
              "replacement": "$1"
            }
          },
          "filter": {
            "max_token_truncate": {
              "type": "truncate",
              "length": "32766"
            }
          }
        }
      }
    },
    "mappings": {
      "properties": {
        "<field>": {
          "type": "keyword",
          "ignore_above": 4096,
          "fields": {
            "security": {
              "type": "text",
              "analyzer": "es_stk_analyzer"
            }
          }
        }
      }
    }
  }
}
```

Every field that supports `.security` uses the same `keyword` + `.security` `text` pattern used in the preceding example. Apply it to each field you want to search case-insensitively. The authoritative list of these fields (about 208) and the `es_stk_analyzer` definition come from the [Corelight ECS Templates](https://github.com/corelight/ecs-templates) `protocol_log` mappings (`templates/component/component_template/corelight-ecs-component-protocol_log-mappings.json`), which you can use to build the complete `@custom` component template.

To apply it, either:

- **Kibana UI:** go to **Management → Stack Management → Index Management → Component Templates**, open each `logs-corelight.<dataset>@custom` template, choose **Manage → Edit**, and paste the template body in the **Load JSON** flyout.
- **API:** `PUT _component_template/logs-corelight.<dataset>@custom` with the template body for each protocol dataset.

Notes:

- This affects **new** backing indices created after the next rollover or data stream creation. Reindex existing indices if you need `.security` on historical data.
- Re-applying is safe and is not required after upgrades (Fleet does not overwrite `@custom` templates).

## Upgrading to 2.0.0 (breaking changes)

Version 2.0.0 aligns the integration with the original [Corelight ECS Templates](https://github.com/corelight/ecs-templates) behavior and changes where some events are stored. Review before upgrading:

- **Previously installed standalone assets:** Review any custom pipelines and templates before upgrading. Disable scheduled runs of the standalone installer for this integration and switch the exporter to the package's entry data stream. Verify ingestion before retiring any assets that other exporters might still use.
- **Metric and system events** now index into `logs-corelight.metric-*` and `logs-corelight.system-*` (with `data_stream.type: logs`) instead of the previous `zeek-corelight.*` indices. The `zeek-*` name is not a valid Fleet data stream, and those indices were created unmanaged (default 1000-field limit) which could drop large metric documents.
- **Pipeline parse failures** now index into `logs-corelight.parse_failures-*` instead of `parse_failures-corelight.pipeline_error-*`.
- Any dashboards, saved searches, alerts, or external tooling that reference the old `zeek-corelight.*` or `parse_failures-corelight.*` index names must be updated to the new `logs-corelight.*` names. The integration's own shipped dashboards are unaffected (they query via data views / `data_stream.dataset`).
- Parsed field content is unchanged — only the destination index names differ.

Optional parity step — the original `.security` case-insensitive search sub-fields (and the custom `es_stk_analyzer`) cannot be shipped in the package (Fleet allows only `pattern` analyzers). To restore them, follow [Enable case-insensitive search on `.security` sub-fields](#4-optional-enable-case-insensitive-search-on-security-sub-fields) in Setup.

## Troubleshooting

- **No data appears in Elasticsearch.** Confirm the sensor can reach Elasticsearch, its credentials are valid, and the exporter targets `logs-corelight.log-<namespace>`.
- **Fields are not parsed into ECS.** Verify that version 2.0.0 or later is installed in Kibana. In **Stack Management**, check the `logs-corelight.log` index template and its default ingest pipeline. Check that the exporter does not override it with an older standalone pipeline.
- **Events landing in `logs-corelight.parse_failures-*`.** Check the original record for missing log type or timestamp information and inspect `error.message` when present. A valid log type without a matching parser normally routes to `logs-corelight.unknown-*`.
- **Dashboards show no results after upgrading.** Verify any custom saved searches or alerts were updated from the old `zeek-corelight.*` / `parse_failures-corelight.*` index names to the new `logs-corelight.*` names (see the upgrade notes above).

## Reference

- [Corelight](https://corelight.com/)
- [Corelight ECS Templates](https://github.com/corelight/ecs-templates)
- [Corelight ecs-mapping](https://github.com/corelight/ecs-mapping)
