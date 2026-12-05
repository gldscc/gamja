import * as React from 'react';
import * as SelectPrimitive from '@radix-ui/react-select';
import { Check, ChevronDown, ChevronUp } from 'lucide-react';
import { cn } from '@/lib/utils';

export type SelectTone = 'light' | 'obsidian';

const SelectToneContext = React.createContext<SelectTone>('light');

export interface SelectProps
  extends React.ComponentPropsWithoutRef<typeof SelectPrimitive.Root> {
  tone?: SelectTone;
}

export function Select({ tone = 'light', ...props }: SelectProps) {
  return (
    <SelectToneContext.Provider value={tone}>
      <SelectPrimitive.Root {...props} />
    </SelectToneContext.Provider>
  );
}

export const SelectValue = SelectPrimitive.Value;

export const SelectTrigger = React.forwardRef<
  React.ElementRef<typeof SelectPrimitive.Trigger>,
  React.ComponentPropsWithoutRef<typeof SelectPrimitive.Trigger> & {
    tone?: SelectTone;
    size?: 'sm' | 'md';
  }
>(({ className, children, tone: propTone, size = 'md', ...props }, ref) => {
  const ctxTone = React.useContext(SelectToneContext);
  const tone = propTone ?? ctxTone;
  const isObsidian = tone === 'obsidian';

  return (
    <SelectPrimitive.Trigger
      ref={ref}
      className={cn(
        'inline-flex w-full items-center justify-between gap-2 rounded-lg border px-3 text-left text-xs font-medium transition-gamja-fast focus:outline-none disabled:cursor-not-allowed disabled:opacity-50',
        size === 'sm' ? 'h-7 px-2.5' : 'h-8 px-3',
        isObsidian
          ? 'border-rail-border bg-rail text-rail-ink hover:bg-rail-surface focus-visible:outline-rail-ink'
          : 'border-line bg-surface text-ink hover:bg-canvas focus-visible:outline-ink',
        className,
      )}
      {...props}
    >
      <span className="truncate">{children}</span>
      <SelectPrimitive.Icon asChild>
        <ChevronDown
          className={cn(
            'h-3.5 w-3.5 shrink-0',
            isObsidian ? 'text-rail-muted' : 'text-muted',
          )}
        />
      </SelectPrimitive.Icon>
    </SelectPrimitive.Trigger>
  );
});
SelectTrigger.displayName = SelectPrimitive.Trigger.displayName;

export const SelectContent = React.forwardRef<
  React.ElementRef<typeof SelectPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof SelectPrimitive.Content> & { tone?: SelectTone }
>(({ className, children, position = 'popper', tone: propTone, ...props }, ref) => {
  const ctxTone = React.useContext(SelectToneContext);
  const tone = propTone ?? ctxTone;
  const isObsidian = tone === 'obsidian';

  return (
    <SelectPrimitive.Portal>
      <SelectPrimitive.Content
        ref={ref}
        position={position}
        sideOffset={4}
        className={cn(
          'z-50 max-h-64 min-w-[8rem] overflow-hidden rounded-lg border shadow-lg transition-gamja-fast',
          isObsidian
            ? 'border-rail-border bg-rail-surface text-rail-ink'
            : 'border-line bg-surface text-ink',
          className,
        )}
        {...props}
      >
        <SelectPrimitive.ScrollUpButton className="flex h-6 items-center justify-center">
          <ChevronUp className="h-3.5 w-3.5" />
        </SelectPrimitive.ScrollUpButton>
        <SelectPrimitive.Viewport className="p-1">{children}</SelectPrimitive.Viewport>
        <SelectPrimitive.ScrollDownButton className="flex h-6 items-center justify-center">
          <ChevronDown className="h-3.5 w-3.5" />
        </SelectPrimitive.ScrollDownButton>
      </SelectPrimitive.Content>
    </SelectPrimitive.Portal>
  );
});
SelectContent.displayName = SelectPrimitive.Content.displayName;

export const SelectItem = React.forwardRef<
  React.ElementRef<typeof SelectPrimitive.Item>,
  React.ComponentPropsWithoutRef<typeof SelectPrimitive.Item>
>(({ className, children, ...props }, ref) => {
  const tone = React.useContext(SelectToneContext);
  const isObsidian = tone === 'obsidian';

  return (
    <SelectPrimitive.Item
      ref={ref}
      className={cn(
        'relative flex w-full cursor-pointer select-none items-center rounded-md py-1.5 pr-7 pl-2.5 text-xs outline-none transition-gamja-fast data-[disabled]:pointer-events-none data-[disabled]:opacity-40',
        isObsidian
          ? 'text-rail-ink focus:bg-rail-hover data-[highlighted]:bg-rail-hover'
          : 'text-ink focus:bg-soft data-[highlighted]:bg-soft',
        className,
      )}
      {...props}
    >
      <SelectPrimitive.ItemText>{children}</SelectPrimitive.ItemText>
      <span className="absolute right-2 flex h-3.5 w-3.5 items-center justify-center">
        <SelectPrimitive.ItemIndicator>
          <Check className="h-3.5 w-3.5" />
        </SelectPrimitive.ItemIndicator>
      </span>
    </SelectPrimitive.Item>
  );
});
SelectItem.displayName = SelectPrimitive.Item.displayName;
