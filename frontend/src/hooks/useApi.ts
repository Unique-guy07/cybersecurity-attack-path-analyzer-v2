import { useCallback, useEffect, useState } from "react";
import { ApiClientError } from "../services/api/client";

export function useApi<T>(loader: () => Promise<T>, dependencies: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiClientError | null>(null);
  const reload = useCallback(async () => {
    setLoading(true); setError(null);
    try { setData(await loader()); } catch (err) { setError(err instanceof ApiClientError ? err : new ApiClientError("Unexpected request failure", 0)); }
    finally { setLoading(false); }
  // The caller controls loader identity through dependencies.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, dependencies);
  useEffect(() => { void reload(); }, [reload]);
  return { data, loading, error, reload };
}
