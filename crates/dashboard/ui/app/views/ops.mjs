import { badge, byteText, escapeHtml as e, icon, number } from '../format.mjs';
import { pageWindow, pagedSurface, pagination } from '../controls/pagination.mjs';
import { t } from '../i18n.mjs';
import { keyValueList, pagedTable, summaryBar } from './primitives.mjs';

function formatUtc(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n) || n <= 0) return '—';
  return new Date(n).toISOString().replace('T', ' ').slice(0, 19);
}

function deriveLocalErasureSummary(snapshot, clusterSnapshot) {
  const agents = Array.isArray(clusterSnapshot?.agents) ? clusterSnapshot.agents : [];
  const healthyNodes = agents.length
    ? agents.filter((a) => !['fenced', 'maintenance', 'draining'].includes(a.node_state)).length
    : snapshot?.runtime?.state === 'ready'
      ? 1
      : 0;
  const devices = Array.isArray(snapshot?.devices) ? snapshot.devices.length : 0;
  let layout = '1-way single-node';
  let tolerance = 0;
  let replicas = Math.min(3, Math.max(1, healthyNodes));
  let hint = t('erasure.hint.need_3');
  if (healthyNodes >= 16) {
    layout = 'LRC(12+2+2)';
    tolerance = 2;
    hint = t('erasure.hint.max');
  } else if (healthyNodes >= 10) {
    layout = 'RS(8+2)';
    tolerance = 2;
    hint = t('erasure.hint.need_16');
  } else if (healthyNodes >= 6) {
    layout = 'RS(4+2)';
    tolerance = 2;
    hint = t('erasure.hint.need_10');
  } else if (healthyNodes >= 3) {
    layout = 'RS(2+1)';
    tolerance = 1;
    hint = t('erasure.hint.need_6');
  } else if (healthyNodes === 2) {
    layout = '2-way synchronous mirror';
    tolerance = 0;
    hint = t('erasure.hint.need_3');
  } else if (healthyNodes === 1 && devices >= 4) {
    layout = devices >= 6 ? 'RS(4+2) single-node disk EC' : 'RS(2+1) single-node disk EC';
    tolerance = devices >= 6 ? 2 : 1;
    hint = t('erasure.hint.need_3');
  }
  return {
    policy: 'auto',
    healthy_nodes: healthyNodes,
    parity_layout: layout,
    node_tolerance: tolerance,
    resolution: {
      tier1_replicas: replicas,
      tier2_scheme: null,
      single_node_disk_ec: healthyNodes === 1 && devices >= 4,
      upgrade_blocked_reason: null,
      next_upgrade_hint: hint,
    },
  };
}

export function erasureAutoBanner(erasureStatus = null, snapshot = null, clusterSnapshot = null) {
  const data = erasureStatus || deriveLocalErasureSummary(snapshot, clusterSnapshot);
  const isManual =
    typeof data.policy === 'object' && data.policy !== null && 'manual' in data.policy;
  const policyBadge = isManual ? badge('manual') : badge('auto');
  const res = data.resolution || {};
  const toleranceCount = Number(data.node_tolerance ?? 0);
  const toleranceText = `${toleranceCount} ${t('erasure.faults_unit')}`;
  const layoutText = data.parity_layout || '—';
  const hintText = res.upgrade_blocked_reason || res.next_upgrade_hint || t('erasure.hint.default');

  return `<section id="erasure-auto-card" class="panel erasure-auto-card" aria-label="${e(t('erasure.title'))}">
    <div class="panel-heading">
      <div class="panel-title">
        ${icon('shield')}
        <div>
          <h2>${e(t('erasure.title'))}</h2>
          <p>${e(t('erasure.subtitle'))}</p>
        </div>
      </div>
      ${policyBadge}
    </div>
    <div class="panel-body">
      ${keyValueList(
        [
          [t('erasure.parity_layout'), e(layoutText), { mono: true }],
          [t('erasure.tier1_replicas'), `${e(number(res.tier1_replicas ?? 1))}×`, { mono: true }],
          [t('erasure.node_tolerance'), e(toleranceText), { mono: true }],
          [t('erasure.healthy_nodes'), e(number(data.healthy_nodes ?? 0)), { mono: true }],
        ],
        'erasure-kv-grid',
      )}
      <aside class="notice erasure-hint-notice">
        ${icon('info')}
        <div>
          <strong>${e(t('erasure.upgrade_hint_label'))}</strong>
          <p>${e(hintText)}</p>
        </div>
      </aside>
    </div>
  </section>`;
}

export function observabilityHooksPanel(state = {}) {
  const {
    opsTelemetry = null,
    telemetryWindow = '1m',
    outboxEvents = [],
    outboxPage = 1,
    hooksList = [],
    hooksPage = 1,
    hookDlq = [],
    hookDlqPage = 1,
    eventsStreaming = false,
  } = state;

  const telSummary = opsTelemetry
    ? summaryBar(
        [
          {
            label: t('ops.tel.nodes'),
            valueHtml: `${e(number(opsTelemetry.healthy_nodes))}/${e(number(opsTelemetry.total_nodes))}`,
            subHtml: `${e(number(opsTelemetry.degraded_nodes))} ${e(t('ops.tel.degraded'))}`,
          },
          {
            label: t('ops.tel.capacity'),
            valueHtml: byteText(opsTelemetry.used_capacity_bytes),
            subHtml: `${e(t('overview.used_of'))} ${byteText(opsTelemetry.total_capacity_bytes)}`,
          },
          {
            label: t('ops.tel.iops'),
            valueHtml: e(number(opsTelemetry.total_iops)),
            subHtml: `${byteText(opsTelemetry.total_bandwidth_bps, true)}/s`,
          },
          {
            label: t('ops.tel.p99'),
            valueHtml:
              typeof opsTelemetry.p99_latency_us === 'number'
                ? `${e(number(opsTelemetry.p99_latency_us))} µs`
                : '—',
            subHtml: `${e(t('ops.tel.window'))}: ${e(telemetryWindow)}`,
          },
        ],
        'ops-telemetry-bar',
      )
    : `<p class="muted ops-empty-note">${e(t('ops.tel.unavailable'))}</p>`;

  const events = Array.isArray(outboxEvents) ? [...outboxEvents].reverse() : [];
  const evPage = pageWindow(events.length, outboxPage, 5);
  const evRows = events
    .slice(evPage.start, evPage.end)
    .map((rec) => {
      const ev = rec.event || rec;
      const summary = ev.data?.summary || ev.source || '—';
      return `<tr>
        <td class="mono">#${e(rec.seq ?? '—')}</td>
        <td class="mono">${e(formatUtc(ev.time_ms ?? rec.created_at_ms))}</td>
        <td class="mono">${e(ev.type || ev.event_type || '—')}</td>
        <td class="mono">${e(ev.subject || '—')}</td>
        <td>${badge(ev.severity || 'info')}</td>
        <td>${e(summary)}</td>
      </tr>`;
    })
    .join('');

  const hooks = Array.isArray(hooksList) ? hooksList : [];
  const hkPage = pageWindow(hooks.length, hooksPage, 5);
  const hkRows = hooks
    .slice(hkPage.start, hkPage.end)
    .map(
      (h) => `<tr>
        <td><strong>${e(h.name || h.id)}</strong><div class="mono muted">${e(h.id)}</div></td>
        <td>${badge(h.preset || 'webhook')}</td>
        <td class="mono">${e(h.url)}</td>
        <td class="mono">${e(h.secret_masked || '—')}</td>
        <td>${badge(h.enabled === false ? 'disabled' : 'enabled')}</td>
        <td>
          <div class="ops-row-actions">
            <button type="button" class="button secondary" data-hook-test="${e(h.id)}">${e(t('ops.hooks.test'))}</button>
            <button type="button" class="button secondary" data-hook-delete="${e(h.id)}">${e(t('ops.hooks.delete'))}</button>
          </div>
        </td>
      </tr>`,
    )
    .join('');

  const dlq = Array.isArray(hookDlq) ? hookDlq : [];
  const dlqP = pageWindow(dlq.length, hookDlqPage, 5);
  const dlqRows = dlq
    .slice(dlqP.start, dlqP.end)
    .map(
      (entry) => `<tr>
        <td class="mono">${e(entry.entry_id)}</td>
        <td class="mono">${e(entry.hook_id)}</td>
        <td class="mono">${e(entry.event?.type || entry.event?.event_type || '—')}</td>
        <td class="mono">${e(number(entry.attempts))}</td>
        <td>${e(entry.last_error || '—')}</td>
        <td><button type="button" class="button secondary" data-hook-dlq-replay="${e(entry.entry_id)}">${e(t('ops.hooks.replay'))}</button></td>
      </tr>`,
    )
    .join('');

  const presetOptions = [
    ['webhook', 'Webhook'],
    ['slack', 'Slack'],
    ['discord', 'Discord'],
    ['teams', 'Teams'],
    ['pager_duty', 'PagerDuty'],
    ['opsgenie', 'Opsgenie'],
  ]
    .map(([val, label]) => `<option value="${e(val)}">${e(label)}</option>`)
    .join('');

  return `<section id="ops-observability-panel" class="ops-stack">
    <article class="panel">
      <div class="panel-heading">
        <div>
          <h2>${e(t('ops.tel.title'))}</h2>
          <p>${e(t('ops.tel.subtitle'))}</p>
        </div>
        <div class="segmented" role="group" aria-label="${e(t('ops.tel.window'))}">
          ${['1m', '5m', '1h']
            .map(
              (w) =>
                `<button type="button" data-telemetry-window="${w}" class="${telemetryWindow === w ? 'active' : ''}" aria-pressed="${telemetryWindow === w}">${w}</button>`,
            )
            .join('')}
        </div>
      </div>
      <div class="panel-body">${telSummary}</div>
    </article>

    <article class="panel">
      <div class="panel-heading">
        <div>
          <h2>${e(t('ops.events.title'))} <span class="muted">(${events.length})</span></h2>
          <p>${e(t('ops.events.subtitle'))}</p>
        </div>
        <button type="button" class="button secondary" data-events-stream-toggle aria-pressed="${eventsStreaming}">${e(eventsStreaming ? t('ops.events.stream_on') : t('ops.events.stream_off'))}</button>
      </div>
      ${pagedTable({
        headHtml: `<tr><th>${e(t('cluster.th.seq'))}</th><th>${e(t('cluster.th.timestamp'))}</th><th>${e(t('ops.events.th_type'))}</th><th>${e(t('ops.events.th_subject'))}</th><th>${e(t('ops.events.th_severity'))}</th><th>${e(t('cluster.th.detail'))}</th></tr>`,
        bodyHtml: evRows,
        emptyHtml: e(t('ops.events.empty')),
        scope: 'OutboxEvents',
        pageInfo: evPage,
        size: 'sm',
      })}
    </article>

    <article class="panel">
      <div class="panel-heading">
        <div>
          <h2>${e(t('ops.hooks.title'))} <span class="muted">(${hooks.length})</span></h2>
          <p>${e(t('ops.hooks.subtitle'))}</p>
        </div>
      </div>
      <div class="panel-body">
        <form id="hook-upsert-form" class="hook-form-grid">
          <input id="hook-id" name="id" required maxlength="128" placeholder="${e(t('ops.hooks.id_placeholder'))}" aria-label="${e(t('ops.hooks.id_label'))}" autocomplete="off" />
          <input id="hook-name" name="name" required maxlength="128" placeholder="${e(t('ops.hooks.name_placeholder'))}" aria-label="${e(t('ops.hooks.name_label'))}" autocomplete="off" />
          <select id="hook-preset" name="preset" aria-label="${e(t('ops.hooks.preset_label'))}">${presetOptions}</select>
          <input id="hook-url" name="url" type="url" required maxlength="2048" placeholder="https://hooks.example.com/..." aria-label="${e(t('ops.hooks.url_label'))}" autocomplete="off" />
          <input id="hook-secret" name="secret" type="password" maxlength="1024" placeholder="${e(t('ops.hooks.secret_placeholder'))}" aria-label="${e(t('ops.hooks.secret_label'))}" autocomplete="new-password" />
          <select id="hook-severity" name="min_severity" aria-label="${e(t('ops.events.th_severity'))}">
            <option value="info">${e(t('ops.severity.info'))}</option>
            <option value="warning">${e(t('ops.severity.warning'))}</option>
            <option value="critical">${e(t('ops.severity.critical'))}</option>
          </select>
          <button type="submit" class="button primary">${e(t('ops.hooks.save'))}</button>
        </form>
      </div>
      ${pagedTable({
        headHtml: `<tr><th>${e(t('ops.hooks.th_name'))}</th><th>${e(t('ops.hooks.th_preset'))}</th><th>${e(t('ops.hooks.th_url'))}</th><th>${e(t('ops.hooks.th_secret'))}</th><th>${e(t('cluster.th.state'))}</th><th>${e(t('cluster.th.action'))}</th></tr>`,
        bodyHtml: hkRows,
        emptyHtml: e(t('ops.hooks.empty')),
        scope: 'Hooks',
        pageInfo: hkPage,
        size: 'sm',
      })}
      <div class="panel-heading">
        <h3>${e(t('ops.hooks.dlq_title'))} <span class="muted">(${dlq.length})</span></h3>
      </div>
      ${pagedTable({
        headHtml: `<tr><th>${e(t('ops.hooks.dlq_id'))}</th><th>${e(t('ops.hooks.th_name'))}</th><th>${e(t('ops.events.th_type'))}</th><th>${e(t('ops.hooks.dlq_attempts'))}</th><th>${e(t('ops.hooks.dlq_error'))}</th><th>${e(t('cluster.th.action'))}</th></tr>`,
        bodyHtml: dlqRows,
        emptyHtml: e(t('ops.hooks.dlq_empty')),
        scope: 'HookDlq',
        pageInfo: dlqP,
        size: 'xs',
      })}
    </article>
  </section>`;
}

export function autopilotPanel(state = {}) {
  const {
    autopilotStatus = null,
    autopilotAnswer = null,
    autopilotBusy = false,
    autopilotIncidentPage = 1,
    autopilotCardPage = 1,
    autopilotAuditPage = 1,
  } = state;

  const configured = autopilotStatus?.configured === true;
  const standaloneUnconfigured =
    !autopilotStatus || (autopilotStatus.standalone === true && autopilotStatus.enabled === false);
  const modeBadge = configured ? badge('enabled') : badge('disabled');
  const modelLine = standaloneUnconfigured
    ? t('autopilot.unconfigured_hint')
    : `${autopilotStatus.fast_model || '—'} → ${autopilotStatus.deep_model || '—'}${configured ? '' : ` · ${t('autopilot.llm_unconfigured')}`}`;
  const standaloneNoticeHtml = standaloneUnconfigured
    ? `<aside id="autopilot-standalone-notice" class="notice">
        ${icon('info')}
        <div>
          <p>${e(t('autopilot.standalone_disabled_notice'))}</p>
        </div>
      </aside>`
    : '';

  const answerHtml = autopilotAnswer
    ? `<div id="autopilot-answer-box" class="autopilot-answer-box">
        <div class="autopilot-answer-meta">
          ${autopilotAnswer.model_used ? `<span class="badge">${e(autopilotAnswer.model_used)}</span>` : badge('disabled')}
          ${autopilotAnswer.escalated_to_deep ? `<span class="badge dark">${e(t('autopilot.deep_escalated'))}</span>` : ''}
          <span class="mono muted">${e(t('autopilot.steps'))}: ${e(number(autopilotAnswer.steps_taken ?? 0))}</span>
          <span class="mono muted">${e(t('autopilot.redactions'))}: ${e(number(autopilotAnswer.scrub_report?.total_redactions ?? 0))}</span>
        </div>
        <p>${e(autopilotAnswer.answer || '—')}</p>
      </div>`
    : '';

  const incidents = Array.isArray(autopilotStatus?.incidents) ? autopilotStatus.incidents : [];
  const incPage = pageWindow(incidents.length, autopilotIncidentPage, 5);
  const incRows = incidents
    .slice(incPage.start, incPage.end)
    .map(
      (inc) => `<tr>
        <td class="mono">${e(inc.incident_id)}</td>
        <td class="mono">${e(inc.cluster)}/${e(inc.zone)}/${e(inc.subject)}</td>
        <td>${badge(inc.max_severity || 'info')}</td>
        <td class="mono">${e(number(inc.alert_count))} (${e(number(inc.suppressed_duplicates))} ${e(t('autopilot.suppressed'))})</td>
        <td>${e(inc.latest_summary || '—')}</td>
      </tr>`,
    )
    .join('');

  const cards = Array.isArray(autopilotStatus?.cards) ? [...autopilotStatus.cards].reverse() : [];
  const cardP = pageWindow(cards.length, autopilotCardPage, 4);
  const cardItems = cards
    .slice(cardP.start, cardP.end)
    .map((c) => {
      const pending = c.status === 'pending';
      const actionsHtml = pending
        ? `<div class="approval-actions">
            <button type="button" class="button primary" data-autopilot-approve="${e(c.card_id)}">${e(t('autopilot.approve'))}</button>
            <button type="button" class="button secondary" data-autopilot-reject="${e(c.card_id)}">${e(t('autopilot.reject'))}</button>
          </div>`
        : `<p class="muted mono">${e(c.decided_by || 'operator')} · ${e(formatUtc(c.decided_at_ms))}</p>`;
      return `<article class="panel approval-card" data-approval-card="${e(c.card_id)}">
        <div class="panel-heading">
          <div>
            <h3>${e(c.action_name)}</h3>
            <small class="mono muted">${e(c.card_id)}${c.incident_id ? ` · ${e(c.incident_id)}` : ''}</small>
          </div>
          ${badge(c.status || 'pending')}
        </div>
        <div class="panel-body">
          ${keyValueList(
            [
              [t('autopilot.blast_radius'), e(c.blast_radius || '—')],
              [t('autopilot.rollback_hint'), e(c.rollback_hint || '—'), { mono: true }],
            ],
            'approval-kv',
          )}
          <p class="approval-evidence">${e(c.evidence_summary || '')}</p>
          ${actionsHtml}
        </div>
      </article>`;
    })
    .join('');

  const cardsSurface = pagedSurface({
    bodyHtml: cardItems || `<div class="empty-state">${e(t('autopilot.no_cards'))}</div>`,
    footerHtml: pagination('AutopilotCards', cardP),
    size: 'sm',
    bodyClass: 'approval-card-grid',
  });

  const auditEntries = Array.isArray(autopilotStatus?.audit_entries)
    ? [...autopilotStatus.audit_entries].reverse()
    : [];
  const audP = pageWindow(auditEntries.length, autopilotAuditPage, 5);
  const audRows = auditEntries
    .slice(audP.start, audP.end)
    .map(
      (entry) => `<tr>
        <td class="mono">#${e(entry.seq)}</td>
        <td class="mono">${e(formatUtc(entry.timestamp_ms))}</td>
        <td class="mono">${e(entry.actor)}</td>
        <td class="mono">${e(entry.tier)}</td>
        <td class="mono">${e(entry.action)}</td>
        <td>${badge(entry.status)}</td>
        <td class="mono">${e(String(entry.entry_hash || '').slice(0, 12))}…</td>
      </tr>`,
    )
    .join('');

  const chainValid = autopilotStatus ? autopilotStatus.chain_valid !== false : true;
  const headHash = autopilotStatus?.audit_head_hash
    ? `${String(autopilotStatus.audit_head_hash).slice(0, 16)}…`
    : '—';

  return `<section id="autopilot-panel" class="panel autopilot-panel">
    <div class="panel-heading">
      <div class="panel-title">
        ${icon('shield')}
        <div>
          <h2>${e(t('autopilot.title'))}</h2>
          <p class="mono">${e(modelLine)}</p>
        </div>
      </div>
      ${modeBadge}
    </div>
    <div class="panel-body ops-stack">
      ${standaloneNoticeHtml}
      <form id="autopilot-ask-form" class="autopilot-ask-form">
        <input id="autopilot-question" name="question" required maxlength="8192" placeholder="${e(t('autopilot.ask_placeholder'))}" aria-label="${e(t('autopilot.ask_label'))}" autocomplete="off" />
        <button id="autopilot-ask-submit" type="submit" class="button primary"${autopilotBusy || standaloneUnconfigured ? ' disabled' : ''}>${e(t('autopilot.ask_submit'))}</button>
      </form>
      ${answerHtml}

      <div>
        <div class="section-toolbar"><h3>${e(t('autopilot.incidents_title'))} <span class="muted">(${incidents.length})</span></h3></div>
        ${pagedTable({
          headHtml: `<tr><th>${e(t('autopilot.th_incident'))}</th><th>${e(t('autopilot.th_scope'))}</th><th>${e(t('ops.events.th_severity'))}</th><th>${e(t('autopilot.th_alerts'))}</th><th>${e(t('cluster.th.detail'))}</th></tr>`,
          bodyHtml: incRows,
          emptyHtml: e(t('autopilot.no_incidents')),
          scope: 'AutopilotIncidents',
          pageInfo: incPage,
          size: 'sm',
        })}
      </div>

      <div>
        <div class="section-toolbar"><h3>${e(t('autopilot.queue_title'))} <span class="muted">(${cards.length})</span></h3></div>
        ${cardsSurface}
      </div>

      <div>
        <div class="section-toolbar audit-chain-bar">
          <h3>${e(t('autopilot.audit_title'))}</h3>
          <span class="cluster-actions">
            ${badge(chainValid ? 'verified' : 'tampered')}
            <span class="mono muted">${e(headHash)}</span>
          </span>
        </div>
        ${pagedTable({
          headHtml: `<tr><th>${e(t('cluster.th.seq'))}</th><th>${e(t('cluster.th.timestamp'))}</th><th>${e(t('cluster.th.actor'))}</th><th>${e(t('autopilot.th_tier'))}</th><th>${e(t('cluster.th.action'))}</th><th>${e(t('cluster.th.state'))}</th><th>${e(t('cluster.th.hash'))}</th></tr>`,
          bodyHtml: audRows,
          emptyHtml: e(t('autopilot.no_audit')),
          scope: 'AutopilotAudit',
          pageInfo: audP,
          size: 'sm',
        })}
      </div>
    </div>
  </section>`;
}
