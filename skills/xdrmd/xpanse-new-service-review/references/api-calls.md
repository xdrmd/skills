# Xpanse API calls

Read this at steps 2 and 4.

## Get All Services

`POST https://api-<your-fqdn>/public_api/v1/assets/get_external_services/`

Headers: `Authorization: <key>`, `x-xdr-auth-id: <key id>`, `Content-Type: application/json`. The connector or environment supplies the key.

Body (first page):

```json
{
  "request_data": {
    "filters": [
      {"field": "first_observed", "operator": "gte", "value": 1797206400000},
      {"field": "is_active", "operator": "in", "value": ["yes"]}
    ],
    "use_page_token": true,
    "search_to": 500,
    "sort": {"field": "first_observed", "keyword": "desc"}
  }
}
```

Body (each next page): the same body with the token from the last reply added.

```json
{"request_data": {"filters": ["...same filters..."], "use_page_token": true, "search_to": 500,
                  "next_page_token": "<reply.next_page_token>"}}
```

- `1797206400000` is 2026-12-14 00:00 UTC. Replace it with your window start.
- `sort.keyword` is `asc` or `desc`. The docs say the values are case-sensitive. Use lower case.
- `first_observed` and `last_observed` take epoch milliseconds with `gte`, `lte` or `range`. `relative_timestamp` takes a look-back such as `7D`.
- `is_active`: the docs list the values `yes` and `no`.
- Paging: page tokens. The public API models say: send `"use_page_token": true` in the first request, and the reply then carries `next_page_token`. With page tokens, `search_to` sets the page size (default 500, and Get All Services returns 500 at most; checked Dec 26, 2026: https://cortex-docs.paloaltonetworks.com/xpanse-api/xpanse-public-api/asset-management). Stop when a reply has no `next_page_token`. Do not mix in `search_from` offsets: offsets can skip or repeat rows when new services arrive during the pull. Whether the next request must repeat the filters: verify in your tenant on the first run. Send them again unless your tenant rejects that.
- The reply holds the list under `reply.external_services`, the count under `reply.total_count` and the token under `reply.next_page_token`. Verify the key names in your tenant on the first run, and check that `total_count` counts every row that matches the filters, not only the page. If it counts the page only, the script stops on a pull of more than one page: tell the engineer, and do not edit the saved replies.
- Save every reply unchanged, in order, as one list in `services.json`: `[{"reply": {...}}, {"reply": {...}}]`. The script stops when the last reply still has a `next_page_token`, when the first reply has no `total_count`, or when the rows differ from `total_count`.

## Fields the script reads

`service_id`, `service_name`, `service_type`, `port`, `protocol`, `ip_address`, `ipv6_address`, `domain`, `externally_detected_providers`, `is_active`, `first_observed`, `discovery_type`, `active_classifications`, `externally_inferred_cves`, `externally_inferred_vulnerability_score`, `business_units`.

`discovery_type` values in the docs: `ColocatedOnIp`, `DirectlyDiscovered`, `Unknown`.

The list endpoint returns `externally_inferred_vulnerability_score` as a string. The script converts it. `first_observed` can arrive as a number or a string. The script converts it too.

## Get Service Details (step 4, and for a row you cannot judge)

`POST /public_api/v1/assets/get_external_service/` returns services in full. Body: `{"request_data": {"service_id_list": ["<id>", "..."]}}`. Send at most 20 IDs per call. The reply holds the services under `reply.details`. The asset-management API page states the field, the batch size and the reply key. Save every reply unchanged in one list, `details.json`. The script joins `reply.details` from each. A service the reply does not return stays `no-data`. Never treat it as closed.

## Tenants on the Cortex platform

Some tenants now run attack surface features inside the Cortex platform, with its own API paths. If the path above returns 404, ask the engineer for the platform's attack surface API and verify it in your tenant before you go on.
