import type * as React from 'react';
import { cn } from '@/lib/utils';

export interface FormFieldProps {
  label: string;
  children: React.ReactNode;
  className?: string;
}

export function FormField({ label, children, className }: FormFieldProps) {
  return (
    <div className={cn('space-y-1.5', className)}>
      <label className="block text-xs font-medium text-[#161616]">{label}</label>
      {children}
    </div>
  );
}
