import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ReviewPanel } from '@/components/pilot/decision-ai/ReviewPanel';
import type { AutopilotApprovalCard, Tier2AiReview } from '@/lib/types';

const SAMPLE_REVIEW: Tier2AiReview = {
  decision: 'escalate_to_human',
  confidence_pct: 88,
  reasoning: 'Replication lag is elevated on node-2; operator confirmation requested.',
  risk_checks: ['quorum_intact', 'no_active_maintenance'],
  model: 'openai/gpt-4o-mini',
  actor: 'decision-ai:openrouter:openai/gpt-4o-mini',
  evidence_hash: 'b3sum-1234567890abcdef',
};

function makeCard(overrides: Partial<AutopilotApprovalCard> = {}): AutopilotApprovalCard {
  return {
    card_id: 'card-1318',
    incident_id: 'inc-1318',
    action_name: 'drain_node',
    status: 'pending',
    blast_radius: 'single node',
    rollback_hint: 'uncordon node-2',
    evidence_summary: 'disk pressure on node-2',
    decided_by: null,
    decided_at_ms: null,
    decision_reason: null,
    ai_review: SAMPLE_REVIEW,
    ...overrides,
  };
}

describe('ReviewPanel', () => {
  it('renders both AI review metadata and recorded human decision metadata when both are present', () => {
    const card = makeCard({
      status: 'approved',
      decided_by: 'operator@example.com',
      decision_reason: 'Verified replica health before draining node-2',
    });

    render(<ReviewPanel review={SAMPLE_REVIEW} card={card} locale="en" />);

    expect(screen.getByText('Verdict')).toBeInTheDocument();
    expect(screen.getByText('Confidence 88%')).toBeInTheDocument();
    expect(screen.getByText('Actor')).toBeInTheDocument();
    expect(screen.getByText(SAMPLE_REVIEW.actor)).toBeInTheDocument();
    expect(screen.getByText(SAMPLE_REVIEW.model)).toBeInTheDocument();
    expect(screen.getByText('Reasoning')).toBeInTheDocument();
    expect(screen.getByText(SAMPLE_REVIEW.reasoning)).toBeInTheDocument();
    expect(screen.getByText(SAMPLE_REVIEW.evidence_hash)).toBeInTheDocument();

    const recorded = screen.getByRole('region', { name: 'Recorded Decision' });
    expect(within(recorded).getByText('Decided By')).toBeInTheDocument();
    expect(within(recorded).getByText('operator@example.com')).toBeInTheDocument();
    expect(within(recorded).getByText('Decision Reason')).toBeInTheDocument();
    expect(
      within(recorded).getByText('Verified replica health before draining node-2'),
    ).toBeInTheDocument();
  });

  it('preserves the no-review fallback with and without recorded decision metadata', () => {
    const { rerender } = render(
      <ReviewPanel review={null} card={makeCard({ ai_review: null })} locale="en" />,
    );

    expect(
      screen.getByText('Decision AI review unavailable (air-gapped or manual fallback).'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Recorded Decision' })).not.toBeInTheDocument();

    rerender(
      <ReviewPanel
        review={null}
        card={makeCard({
          status: 'rejected',
          ai_review: null,
          decided_by: 'admin@example.com',
          decision_reason: 'Deferred until maintenance window',
        })}
        locale="en"
      />,
    );

    expect(
      screen.getByText('Decision AI review unavailable (air-gapped or manual fallback).'),
    ).toBeInTheDocument();
    const recorded = screen.getByRole('region', { name: 'Recorded Decision' });
    expect(within(recorded).getByText('Decided By')).toBeInTheDocument();
    expect(within(recorded).getByText('admin@example.com')).toBeInTheDocument();
    expect(within(recorded).getByText('Decision Reason')).toBeInTheDocument();
    expect(within(recorded).getByText('Deferred until maintenance window')).toBeInTheDocument();
  });

  it('does not display fabricated decision entries for pending cards without decision metadata', () => {
    const { rerender } = render(
      <ReviewPanel review={SAMPLE_REVIEW} card={makeCard()} locale="en" />,
    );

    expect(screen.getByText(SAMPLE_REVIEW.actor)).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Recorded Decision' })).not.toBeInTheDocument();
    expect(screen.queryByText('Decided By')).not.toBeInTheDocument();
    expect(screen.queryByText('Decision Reason')).not.toBeInTheDocument();

    rerender(
      <ReviewPanel
        review={SAMPLE_REVIEW}
        card={makeCard({ decided_by: '   ', decision_reason: '' })}
        locale="en"
      />,
    );
    expect(screen.queryByRole('region', { name: 'Recorded Decision' })).not.toBeInTheDocument();

    rerender(<ReviewPanel review={SAMPLE_REVIEW} card={null} locale="en" />);
    expect(screen.queryByRole('region', { name: 'Recorded Decision' })).not.toBeInTheDocument();
  });

  it('renders only the populated recorded decision field when only one is provided', () => {
    const { rerender } = render(
      <ReviewPanel
        review={SAMPLE_REVIEW}
        card={makeCard({ status: 'approved', decided_by: 'oncall@example.com' })}
        locale="en"
      />,
    );

    let recorded = screen.getByRole('region', { name: 'Recorded Decision' });
    expect(within(recorded).getByText('Decided By')).toBeInTheDocument();
    expect(within(recorded).getByText('oncall@example.com')).toBeInTheDocument();
    expect(within(recorded).queryByText('Decision Reason')).not.toBeInTheDocument();

    rerender(
      <ReviewPanel
        review={SAMPLE_REVIEW}
        card={makeCard({ status: 'rejected', decision_reason: 'Duplicate card' })}
        locale="en"
      />,
    );

    recorded = screen.getByRole('region', { name: 'Recorded Decision' });
    expect(within(recorded).queryByText('Decided By')).not.toBeInTheDocument();
    expect(within(recorded).getByText('Decision Reason')).toBeInTheDocument();
    expect(within(recorded).getByText('Duplicate card')).toBeInTheDocument();
  });

  it('renders localized Korean labels distinguishing recorded decision from AI review', () => {
    const card = makeCard({
      status: 'approved',
      decided_by: 'operator@example.com',
      decision_reason: '노드 상태 확인 후 승인',
    });

    render(<ReviewPanel review={SAMPLE_REVIEW} card={card} locale="ko" />);

    expect(screen.getByText('실행 주체')).toBeInTheDocument();
    expect(screen.getByText('판단 근거')).toBeInTheDocument();

    const recorded = screen.getByRole('region', { name: '기록된 결정' });
    expect(within(recorded).getByText('결정 주체')).toBeInTheDocument();
    expect(within(recorded).getByText('operator@example.com')).toBeInTheDocument();
    expect(within(recorded).getByText('결정 사유')).toBeInTheDocument();
    expect(within(recorded).getByText('노드 상태 확인 후 승인')).toBeInTheDocument();
  });
});
