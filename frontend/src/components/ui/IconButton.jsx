import React, { useState } from "react";
import * as Tooltip from "@radix-ui/react-tooltip";

/**
 * Icon-only button with a tooltip that also names it. `unavailable` keeps the
 * button focusable but blocks the action; pressing it shows the reason, so touch
 * users see it too.
 */
export default function IconButton({ label, icon: Icon, unavailable, onClick, className = "" }) {
  const [open, setOpen] = useState(false);
  const explain = (e) => {
    e.preventDefault(); // Radix closes the tooltip on click otherwise.
    setOpen(true);
  };

  return (
    <Tooltip.Root open={open} onOpenChange={setOpen}>
      <Tooltip.Trigger asChild>
        <button
          type="button"
          aria-label={label}
          aria-disabled={unavailable ? true : undefined}
          onClick={unavailable ? explain : onClick}
          className={`inline-flex h-9 w-9 items-center justify-center rounded text-ink-2 transition-colors ${
            unavailable ? "cursor-not-allowed opacity-60" : "hover:bg-well hover:text-ink"
          } ${className}`}
        >
          <Icon className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
        </button>
      </Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content
          sideOffset={4}
          collisionPadding={8}
          className="z-50 max-w-[260px] rounded bg-ink px-2 py-1 text-xs text-sheet"
        >
          {unavailable || label}
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}
