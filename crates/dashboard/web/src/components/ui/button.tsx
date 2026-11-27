import * as React from 'react';
import { cn } from '@/lib/utils';

export type ButtonVariant = 'primary' | 'secondary' | 'outline' | 'ghost' | 'danger' | 'rail';
export type ButtonSize = 'sm' | 'md' | 'lg' | 'icon';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
}

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    'bg-[#161616] text-[#fafafa] border border-[#161616] hover:bg-[#2c2c2c] hover:border-[#2c2c2c]',
  secondary:
    'bg-[#ffffff] text-[#161616] border border-[#e7e7e7] hover:bg-[#f3f3f3] hover:border-[#d4d4d4]',
  outline:
    'bg-transparent text-[#161616] border border-[#949494] hover:bg-[#f3f3f3]',
  ghost:
    'bg-transparent text-[#595959] border border-transparent hover:bg-[#f3f3f3] hover:text-[#161616]',
  danger:
    'bg-[#b91c1c] text-[#ffffff] border border-[#b91c1c] hover:bg-[#991b1b] hover:border-[#991b1b]',
  rail:
    'bg-[#222222] text-[#f5f5f5] border border-[#3a3a3a] hover:bg-[#2c2c2c]',
};

const SIZE_CLASSES: Record<ButtonSize, string> = {
  sm: 'h-7 px-2.5 text-xs rounded-md',
  md: 'h-8 px-3 text-xs font-medium rounded-lg',
  lg: 'h-9 px-4 text-sm font-medium rounded-lg',
  icon: 'h-8 w-8 p-0 rounded-lg',
};

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant = 'secondary', size = 'md', type = 'button', ...props }, ref) => (
    <button
      ref={ref}
      type={type}
      className={cn(
        'inline-flex items-center justify-center gap-1.5 whitespace-nowrap font-medium transition-gamja disabled:pointer-events-none disabled:opacity-50',
        VARIANT_CLASSES[variant],
        SIZE_CLASSES[size],
        className,
      )}
      {...props}
    />
  ),
);
Button.displayName = 'Button';
