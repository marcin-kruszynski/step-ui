'use client'

import { useEffect, useRef, type ReactNode } from 'react'

export default function Modal({ titleId, onClose, children }: { titleId: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const dialog = ref.current!
    dialog.showModal()
    return () => dialog.close()
  }, [])
  return <dialog ref={ref} aria-labelledby={titleId} className="modal"
    onCancel={event => { event.preventDefault(); onClose() }}>
    {children}
  </dialog>
}
