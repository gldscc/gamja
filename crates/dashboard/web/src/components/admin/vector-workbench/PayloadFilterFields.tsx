import { t } from '@/lib/i18n';
import type { PayloadOpKind } from '@/components/shared/vectorQuery';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';

export interface PayloadFilterFieldsProps {
  payloadOp: PayloadOpKind;
  onChangeOp: (op: PayloadOpKind) => void;
  payloadVal: string;
  onChangeVal: (val: string) => void;
  payloadMax: string;
  onChangeMax: (val: string) => void;
}

export function PayloadFilterFields({
  payloadOp,
  onChangeOp,
  payloadVal,
  onChangeVal,
  payloadMax,
  onChangeMax,
}: PayloadFilterFieldsProps) {
  return (
    <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
      <div className="space-y-1">
        <label className="block text-xs font-medium text-muted">{t('vector.payload_filter')}</label>
        <Select value={payloadOp} onValueChange={(v) => onChangeOp(v as PayloadOpKind)}>
          <SelectTrigger aria-label={t('vector.payload_filter_op')}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="none">{t('vector.no_filter')}</SelectItem>
            <SelectItem value="eq">Eq</SelectItem>
            <SelectItem value="range">Range</SelectItem>
            <SelectItem value="booleq">BoolEq</SelectItem>
            <SelectItem value="tag">TagContainsAny</SelectItem>
          </SelectContent>
        </Select>
      </div>

      <div className="space-y-1">
        <label className="block text-xs font-medium text-muted">
          {payloadOp === 'range' ? t('vector.min_value') : t('vector.filter_value')}
        </label>
        <Input
          value={payloadVal}
          onChange={(e) => onChangeVal(e.target.value)}
          placeholder="acme / 100 / true"
          disabled={payloadOp === 'none'}
        />
      </div>

      <div className="space-y-1">
        <label className="block text-xs font-medium text-muted">{t('vector.max_value')}</label>
        <Input
          value={payloadMax}
          onChange={(e) => onChangeMax(e.target.value)}
          placeholder="500"
          disabled={payloadOp !== 'range'}
        />
      </div>
    </div>
  );
}
