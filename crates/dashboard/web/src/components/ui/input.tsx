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
      'flex h-8 w-full rounded-lg border border-[#e7e7e7] bg-[#ffffff] px-3 py-1.5 text-sm text-[#161616] placeholder:text-[#666666] transition-gamja-fast focus:border-[#161616] focus:outline-none disabled:cursor-not-allowed disabled:bg-[#f3f3f3] disabled:opacity-60',
      className,
    )}
    {...props}
  />
));
Input.displayName = 'Input';
