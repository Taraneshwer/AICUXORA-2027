import React, { useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import Button from "./Button.jsx";

/** Open while `request` is set: { title, body, action, run }. */
export default function ConfirmDialog({ request, onClose }) {
  const [busy, setBusy] = useState(false);

  const confirm = async () => {
    setBusy(true);
    try {
      await request.run();
    } finally {
      setBusy(false);
      onClose();
    }
  };

  return (
    <Dialog.Root open={Boolean(request)} onOpenChange={(open) => !open && !busy && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-ink/40 dark:bg-paper/75" />
        <Dialog.Content
          role="alertdialog"
          className="fixed left-1/2 top-1/3 z-50 w-[calc(100vw-2rem)] max-w-md -translate-x-1/2 -translate-y-1/3 rounded border border-edge bg-sheet p-5 shadow-overlay"
        >
          <Dialog.Title className="text-lg">{request?.title}</Dialog.Title>
          <Dialog.Description className="mt-2 break-words text-ink-2">{request?.body}</Dialog.Description>
          <div className="mt-5 flex justify-end gap-2">
            <Dialog.Close asChild>
              <Button disabled={busy}>Keep it</Button>
            </Dialog.Close>
            <Button variant="primary" onClick={confirm} disabled={busy}>
              {busy ? "Deleting" : request?.action}
            </Button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
