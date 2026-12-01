import * as React from 'react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { ViewerRule } from '@/lib/types';

export interface EffectiveRbacRulesCardProps {
  rules: ViewerRule[];
}

export function EffectiveRbacRulesCard({ rules }: EffectiveRbacRulesCardProps) {
  const [rulePage, setRulePage] = React.useState(1);
  const [rulePageSize, setRulePageSize] = React.useState(5);

  if (rules.length === 0) return null;

  const pagedRules = paginateSlice(rules, rulePage, rulePageSize);

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <CardTitle>Effective RBAC Rules ({rules.length})</CardTitle>
      </CardHeader>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Resource</TableHead>
            <TableHead>Action</TableHead>
            <TableHead>Object</TableHead>
            <TableHead>Effect</TableHead>
            <TableHead>Source</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {pagedRules.rows.map((rule, idx) => (
            <TableRow key={`${rule.resource}-${rule.action}-${rule.object}-${idx}`}>
              <TableCell className="font-mono-gamja text-xs">{rule.resource}</TableCell>
              <TableCell className="font-mono-gamja text-xs">{rule.action}</TableCell>
              <TableCell className="font-mono-gamja text-xs">{rule.object}</TableCell>
              <TableCell className="font-mono-gamja text-xs uppercase">{rule.effect}</TableCell>
              <TableCell className="font-mono-gamja text-xs text-[#595959]">
                {rule.source || '-'}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <PaginationBar
        total={rules.length}
        page={pagedRules.window.page}
        pageSize={rulePageSize}
        onPageChange={setRulePage}
        onPageSizeChange={setRulePageSize}
        ariaLabel="RBAC rules pagination"
      />
    </Card>
  );
}
