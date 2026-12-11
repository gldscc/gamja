import { render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { DecisionAiCardDrawer } from '@/components/pilot/DecisionAiCardDrawer';
import { PrescriptionsSection } from '@/components/pilot/PrescriptionsSection';
import { statusTone } from '@/lib/format';
import type { AutopilotApprovalCard, DecisionPrescription } from '@/lib/types';
import { CONFIGURED_AUTOPILOT_STATUS, SAMPLE_PRESCRIPTIONS } from './fixtures';

describe('Pilot lifecycle status presentation', () => {
  it.each([
    ['pending', 'Pending', 'warn', 'text-warn-strong', 'bg-warn'],
    ['pending_approval', 'Pending approval', 'warn', 'text-warn-strong', 'bg-warn'],
    ['in_flight', 'In flight', 'warn', 'text-warn-strong', 'bg-warn'],
    ['executed', 'Executed', 'success', 'text-ink', 'bg-success'],
    ['approved', 'Approved', 'success', 'text-ink', 'bg-success'],
    ['failed', 'Failed', 'danger', 'text-danger-strong', 'bg-danger'],
    ['rejected', 'Rejected', 'danger', 'text-danger-strong', 'bg-danger'],
    ['denied_by_policy', 'Denied by policy', 'danger', 'text-danger-strong', 'bg-danger'],
    ['rolled_back', 'Rolled back', 'danger', 'text-danger-strong', 'bg-danger'],
    ['suppressed_by_maintenance', 'Suppressed by maintenance', 'warn', 'text-warn-strong', 'bg-warn'],
    ['advisory', 'Advisory', 'neutral', 'text-ink', 'bg-subtle'],
    ['', 'Unknown', 'idle', 'text-muted', 'bg-line-strong'],
    ['future_status', 'future_status', 'neutral', 'text-ink', 'bg-subtle'],
  ] as const)(
    'renders %s with the same lifecycle tone in both list rows and the inspector',
    (state, label, tone, textClass, dotClass) => {
      const prescription: DecisionPrescription = {
        ...SAMPLE_PRESCRIPTIONS[0],
        status: state,
        approval_card_id: null,
        dossier: null,
        ai_review: null,
      };
      const card: AutopilotApprovalCard = {
        ...CONFIGURED_AUTOPILOT_STATUS.cards[0],
        status: state,
        dossier: null,
        ai_review: null,
      };
      const onOpenChange = vi.fn();
      const content = (inspected: 'prescription' | 'card') => (
        <>
          <PrescriptionsSection
            open
            totalCount={2}
            visiblePrescriptions={[prescription]}
            extraCards={[card]}
            cardsById={new Map()}
            prescriptionsByCardId={new Map()}
            confirmVerb="Confirm"
            disabled={false}
            locale="en"
            onToggleOpen={vi.fn()}
            onSendPrompt={vi.fn()}
            onInspect={vi.fn()}
          />
          <DecisionAiCardDrawer
            open
            onOpenChange={onOpenChange}
            card={inspected === 'card' ? card : null}
            prescription={inspected === 'prescription' ? prescription : null}
            locale="en"
            csrfToken="csrf"
          />
        </>
      );

      const { container, rerender } = render(content('prescription'));
      expect(statusTone(state)).toBe(tone);
      const labels = within(container).getAllByText(label);
      expect(labels).toHaveLength(2);
      for (const listLabel of labels) {
        expect(listLabel).toHaveClass(textClass);
        expect(listLabel.querySelector('[aria-hidden="true"]')).toBeNull();
      }

      const expectInspectorTone = () => {
        const inspected = within(screen.getByRole('dialog')).getByText(label);
        expect(inspected).toHaveClass(textClass);
        expect(inspected.querySelector('[aria-hidden="true"]')).toHaveClass(dotClass);
      };
      expectInspectorTone();
      rerender(content('card'));
      expectInspectorTone();
    },
  );
});
