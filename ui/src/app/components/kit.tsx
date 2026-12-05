/** Componentes compartilhados no mesmo estilo do protótipo (cores GitHub Dark, JetBrains Mono/Inter). */
import { useEffect, useState, type ReactNode } from "react";
import { AlertTriangle, X, Zap } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";

export const MONO = "JetBrains Mono, monospace";
export const CARD = { background: "#161B22", border: "1px solid #30363D" } as const;
export const INPUT = {
  background: "#21262D",
  border: "1px solid #30363D",
  color: "#E6EDF3",
  fontFamily: MONO,
  fontSize: "12px",
} as const;

export function Modal({
  open,
  onClose,
  children,
  border = "#30363D",
  width = "max-w-lg",
}: {
  open: boolean;
  onClose: () => void;
  children: ReactNode;
  border?: string;
  width?: string;
}) {
  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          style={{ background: "rgba(0,0,0,0.75)", backdropFilter: "blur(4px)" }}
          onClick={onClose}
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.95, y: 20 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95 }}
            transition={{ duration: 0.2, ease: "easeOut" }}
            className={`relative rounded-2xl p-6 w-full ${width} overflow-y-auto`}
            style={{ background: "#161B22", border: `1px solid ${border}`, maxHeight: "90vh", boxShadow: "0 20px 60px rgba(0,0,0,0.8)" }}
            onClick={(e) => e.stopPropagation()}
          >
            <button onClick={onClose} className="absolute top-4 right-4 p-1 rounded-lg hover:bg-[#21262D] transition-colors">
              <X size={18} color="#8B949E" />
            </button>
            {children}
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

export function KillSwitchConfirm({ open, onConfirm, onCancel }: { open: boolean; onConfirm: () => void; onCancel: () => void }) {
  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="fixed inset-0 z-50 flex items-center justify-center"
          style={{ background: "rgba(0,0,0,0.8)" }}
          onClick={onCancel}
        >
          <motion.div
            initial={{ scale: 0.95, y: 20 }}
            animate={{ scale: 1, y: 0 }}
            exit={{ scale: 0.95 }}
            className="rounded-xl p-8 flex flex-col items-center gap-4 w-full max-w-sm"
            style={{ background: "#161B22", border: "2px solid #F85149" }}
            onClick={(e) => e.stopPropagation()}
          >
            <Zap size={48} color="#F85149" />
            <h3 style={{ color: "#F85149", fontFamily: MONO, fontSize: "20px", fontWeight: 700 }}>Activate Kill Switch?</h3>
            <p className="text-center" style={{ color: "#8B949E", fontSize: "14px", fontFamily: "Inter, sans-serif", lineHeight: 1.6 }}>
              This will immediately block ALL network traffic from your computer. You will lose internet access until you deactivate it here.
            </p>
            <div className="flex gap-3">
              <button
                onClick={onConfirm}
                className="px-6 py-2.5 rounded-lg font-semibold hover:opacity-90 transition-all"
                style={{ background: "#DA3633", color: "#fff", fontSize: "14px" }}
              >
                Activate
              </button>
              <button
                onClick={onCancel}
                className="px-6 py-2.5 rounded-lg transition-all"
                style={{ background: "#21262D", color: "#8B949E", border: "1px solid #30363D", fontSize: "14px" }}
              >
                Cancel
              </button>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

// ---------------- Toast global de erros/avisos ----------------
type ToastMsg = { id: number; text: string; kind: "error" | "info" };
let pushToast: ((t: ToastMsg) => void) | null = null;
let seq = 0;

export function toast(text: string, kind: "error" | "info" = "error") {
  pushToast?.({ id: ++seq, text, kind });
}

export function ToastHost() {
  const [items, setItems] = useState<ToastMsg[]>([]);
  useEffect(() => {
    pushToast = (t) => {
      setItems((s) => [...s, t]);
      setTimeout(() => setItems((s) => s.filter((x) => x.id !== t.id)), 5000);
    };
    return () => {
      pushToast = null;
    };
  }, []);
  return (
    <div className="fixed bottom-4 right-4 z-[60] flex flex-col gap-2" style={{ maxWidth: "420px" }}>
      <AnimatePresence>
        {items.map((t) => (
          <motion.div
            key={t.id}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            className="flex items-start gap-2 px-4 py-3 rounded-lg"
            style={{
              background: t.kind === "error" ? "#2D0A0A" : "#0C1A2E",
              border: `1px solid ${t.kind === "error" ? "#F85149" : "#1F6FEB"}`,
              color: t.kind === "error" ? "#F85149" : "#58A6FF",
              fontSize: "13px",
            }}
          >
            <AlertTriangle size={14} className="flex-shrink-0 mt-0.5" />
            <span>{t.text}</span>
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
  );
}

/** Executa uma ação da API mostrando o erro num toast. */
export async function run<T>(fn: () => Promise<T>): Promise<T | undefined> {
  try {
    return await fn();
  } catch (e: any) {
    toast(e?.message ?? String(e));
    return undefined;
  }
}

export function Empty({ text }: { text: string }) {
  return (
    <p className="py-6 text-center" style={{ color: "#6E7681", fontSize: "12px", fontFamily: MONO }}>
      {text}
    </p>
  );
}
