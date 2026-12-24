import React from "react";
import * as RadixSelect from "@radix-ui/react-select";
import { Check, ChevronDown } from "lucide-react";

/** options: [{ value, label, detail? }] */
export default function Select({ value, onChange, options, label, id, placeholder, className = "", disabled }) {
  return (
    <RadixSelect.Root value={value || undefined} onValueChange={onChange} disabled={disabled}>
      <RadixSelect.Trigger
        id={id}
        aria-label={id ? undefined : label}
        className={`field inline-flex min-w-0 items-center justify-between gap-2 text-left hover:bg-well disabled:cursor-not-allowed disabled:text-ink-3 ${className}`}
      >
        <span className="truncate">
          <RadixSelect.Value placeholder={placeholder} />
        </span>
        <RadixSelect.Icon>
          <ChevronDown className="h-4 w-4 shrink-0 text-ink-2" strokeWidth={1.75} aria-hidden="true" />
        </RadixSelect.Icon>
      </RadixSelect.Trigger>
      <RadixSelect.Portal>
        <RadixSelect.Content
          position="popper"
          sideOffset={4}
          collisionPadding={8}
          className="z-50 max-h-[min(24rem,var(--radix-select-content-available-height))] min-w-[var(--radix-select-trigger-width)] max-w-[calc(100vw-1rem)] overflow-hidden rounded border border-edge bg-sheet shadow-overlay"
        >
          <RadixSelect.Viewport className="p-1">
            {options.map((opt) => (
              <RadixSelect.Item
                key={opt.value}
                value={opt.value}
                className="relative cursor-default select-none rounded py-1.5 pl-7 pr-3 text-sm outline-none data-[highlighted]:bg-petrol-soft"
              >
                <RadixSelect.ItemIndicator className="absolute left-2 top-2">
                  <Check className="h-3.5 w-3.5 text-petrol" strokeWidth={2.25} aria-hidden="true" />
                </RadixSelect.ItemIndicator>
                <RadixSelect.ItemText>{opt.label}</RadixSelect.ItemText>
                {opt.detail && <div className="text-xs text-ink-3">{opt.detail}</div>}
              </RadixSelect.Item>
            ))}
          </RadixSelect.Viewport>
        </RadixSelect.Content>
      </RadixSelect.Portal>
    </RadixSelect.Root>
  );
}
