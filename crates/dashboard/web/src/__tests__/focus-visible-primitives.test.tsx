import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';

const GLOBALS_CSS_PATH = resolve(__dirname, '../styles/globals.css');

const OUTLINE_SUPPRESSING_CLASSES = [
  'outline-none',
  'focus:outline-none',
  'focus-visible:outline-none',
  'outline-hidden',
  'focus:outline-hidden',
  'focus-visible:outline-hidden',
];

function expectPreservesCanonicalFocusOutline(element: HTMLElement) {
  const tokens = element.className.split(/\s+/).filter(Boolean);
  for (const forbidden of OUTLINE_SUPPRESSING_CLASSES) {
    expect(tokens, `unexpected ${forbidden} on <${element.tagName.toLowerCase()}>`).not.toContain(
      forbidden,
    );
  }
}

describe('Shared UI keyboard focus-visible indicators', () => {
  it('defines the canonical offset focus-visible outline in globals.css', () => {
    const css = readFileSync(GLOBALS_CSS_PATH, 'utf8');
    expect(css).toMatch(
      /:focus-visible\s*\{[^}]*outline:\s*2px\s+solid\s+var\(--editorial-ink\);[^}]*outline-offset:\s*2px;[^}]*\}/s,
    );
    expect(css).toMatch(/--color-ink:\s*#161616;/);
    expect(css).toMatch(/--color-rail:\s*#151515;/);
    expect(css).toMatch(/--color-rail-ink:\s*#f5f5f5;/);
  });

  it('preserves keyboard focus indicator on unchecked and checked switches', async () => {
    const user = userEvent.setup();
    render(
      <div>
        <Switch aria-label="Unchecked switch" />
        <Switch aria-label="Checked switch" defaultChecked />
      </div>,
    );

    const unchecked = screen.getByRole('switch', { name: 'Unchecked switch' });
    const checked = screen.getByRole('switch', { name: 'Checked switch' });

    await user.tab();
    expect(unchecked).toHaveFocus();
    expect(unchecked).toHaveAttribute('data-state', 'unchecked');
    expectPreservesCanonicalFocusOutline(unchecked);

    await user.keyboard(' ');
    expect(unchecked).toHaveFocus();
    expect(unchecked).toHaveAttribute('data-state', 'checked');
    expectPreservesCanonicalFocusOutline(unchecked);

    await user.tab();
    expect(checked).toHaveFocus();
    expect(checked).toHaveAttribute('data-state', 'checked');
    expectPreservesCanonicalFocusOutline(checked);
  });

  it('preserves keyboard focus indicator on active, inactive-focused, and content tabs', async () => {
    const user = userEvent.setup();
    render(
      <Tabs defaultValue="overview" activationMode="manual">
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="settings">Settings</TabsTrigger>
        </TabsList>
        <TabsContent value="overview">Overview panel</TabsContent>
        <TabsContent value="settings">Settings panel</TabsContent>
      </Tabs>,
    );

    const overviewTab = screen.getByRole('tab', { name: 'Overview' });
    const settingsTab = screen.getByRole('tab', { name: 'Settings' });
    const overviewPanel = screen.getByRole('tabpanel');

    await user.tab();
    expect(overviewTab).toHaveFocus();
    expect(overviewTab).toHaveAttribute('data-state', 'active');
    expectPreservesCanonicalFocusOutline(overviewTab);

    // Move focus to the inactive tab without activating it so focus and active state diverge.
    await user.keyboard('{ArrowRight}');
    expect(settingsTab).toHaveFocus();
    expect(settingsTab).toHaveAttribute('data-state', 'inactive');
    expect(overviewTab).toHaveAttribute('data-state', 'active');
    expectPreservesCanonicalFocusOutline(settingsTab);

    await user.tab();
    expect(overviewPanel).toHaveFocus();
    expectPreservesCanonicalFocusOutline(overviewPanel);
  });

  it('preserves canonical focus outline and contrasting tone colors on light and obsidian selects', async () => {
    const user = userEvent.setup();
    render(
      <div>
        <Select defaultValue="a">
          <SelectTrigger aria-label="Light select">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="a">Alpha</SelectItem>
          </SelectContent>
        </Select>
        <Select defaultValue="b" tone="obsidian">
          <SelectTrigger aria-label="Obsidian select">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="b">Beta</SelectItem>
          </SelectContent>
        </Select>
      </div>,
    );

    const lightTrigger = screen.getByRole('combobox', { name: 'Light select' });
    const obsidianTrigger = screen.getByRole('combobox', { name: 'Obsidian select' });

    await user.tab();
    expect(lightTrigger).toHaveFocus();
    expectPreservesCanonicalFocusOutline(lightTrigger);
    expect(lightTrigger.className.split(/\s+/)).toContain('focus-visible:outline-ink');

    await user.tab();
    expect(obsidianTrigger).toHaveFocus();
    expectPreservesCanonicalFocusOutline(obsidianTrigger);
    expect(obsidianTrigger.className.split(/\s+/)).toContain('focus-visible:outline-rail-ink');
  });
});
