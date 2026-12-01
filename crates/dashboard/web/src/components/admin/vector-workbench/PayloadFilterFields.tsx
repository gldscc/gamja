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
        <label className="block text-xs font-medium text-[#595959]">Payload Filter</label>
        <Select value={payloadOp} onValueChange={(v) => onChangeOp(v as PayloadOpKind)}>
          <SelectTrigger aria-label="Payload filter operator">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="none">No filter</SelectItem>
            <SelectItem value="eq">Eq</SelectItem>
            <SelectItem value="range">Range</SelectItem>
            <SelectItem value="booleq">BoolEq</SelectItem>
            <SelectItem value="tag">TagContainsAny</SelectItem>
          </SelectContent>
        </Select>
      </div>

      <div className="space-y-1">
        <label className="block text-xs font-medium text-[#595959]">
          {payloadOp === 'range' ? 'Min Value' : 'Filter Value'}
        </label>
        <Input
          value={payloadVal}
          onChange={(e) => onChangeVal(e.target.value)}
          placeholder="acme / 100 / true"
          disabled={payloadOp === 'none'}
        />
      </div>

      <div className="space-y-1">
        <label className="block text-xs font-medium text-[#595959]">Max Value</label>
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
