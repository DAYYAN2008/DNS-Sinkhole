import { useCallback, useEffect, useRef, useState } from "react";
import { errorMessage } from "../services/api";

export interface Polling<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  paused: boolean;
  setPaused: (p: boolean) => void;
  refresh: () => void;
  setData: (d: T | null) => void;
}

/**
 * Poll an async fetcher every `intervalMs` (sequential, never overlapping).
 * Re-runs immediately when `deps` change; cleans up timers on unmount.
 */
export function usePolling<T>(fetcher: () => Promise<T>, intervalMs = 2000, deps: unknown[] = []): Polling<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [paused, setPaused] = useState(false);
  const [tick, setTick] = useState(0);
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  useEffect(() => {
    let cancelled = false;
    let timer: number | undefined;

    const run = async () => {
      try {
        const result = await fetcherRef.current();
        if (!cancelled) {
          setData(result);
          setError(null);
        }
      } catch (e) {
        if (!cancelled) setError(errorMessage(e));
      } finally {
        if (!cancelled) {
          setLoading(false);
          if (!paused) timer = window.setTimeout(run, intervalMs);
        }
      }
    };
    void run();
    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paused, intervalMs, tick, ...deps]);

  const refresh = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, paused, setPaused, refresh, setData };
}
