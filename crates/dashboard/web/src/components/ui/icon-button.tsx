import * as React from 'react';
import type { LucideIcon } from 'lucide-react';
import { Button, type ButtonProps } from './button';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from './tooltip';

export interface IconButtonProps
  extends Omit<ButtonProps, 'size' | 'icon' | 'children'> {
  icon: LucideIcon;
  /** Shown as the tooltip, and the accessible name unless `aria-label` says more. */
  label: string;
  size?: 'sm' | 'md';
  side?: 'top' | 'right' | 'bottom' | 'left';
}

/** An icon-only action always carries a visible tooltip and an accessible name. */
export const IconButton = React.forwardRef<HTMLButtonElement, IconButtonProps>(
  ({ icon, label, size = 'sm', side = 'top', variant = 'ghost', ...props }, ref) => (
    <TooltipProvider delayDuration={250}>
      <Tooltip>
        <TooltipTrigger asChild>
          <Button
            ref={ref}
            variant={variant}
            size={size === 'sm' ? 'icon-sm' : 'icon'}
            icon={icon}
            aria-label={props['aria-label'] ?? label}
            {...props}
          />
        </TooltipTrigger>
        <TooltipContent side={side}>{label}</TooltipContent>
      </Tooltip>
    </TooltipProvider>
  ),
);
IconButton.displayName = 'IconButton';
