import * as React from 'react';
import { cn } from '@/lib/utils';

export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, type = 'text', ...props }, ref) => (
  <input
    ref={ref}
    type={type}
    className={cn(
      'flex h-8 w-full rounded-lg border border-line bg-surface px-3 py-1.5 text-sm text-ink placeholder:text-subtle transition-gamja-fast focus:border-ink focus:outline-none disabled:cursor-not-allowed disabled:bg-soft disabled:opacity-60',
      className,
    )}
    {...props}
  />
));
Input.displayName = 'Input';
