const API_ROOT = (import.meta.env.VITE_API_BASE_URL || "/api").replace(/\/$/, "");

export async function apiRequest(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers || {});
  const isMutation = !["GET", "HEAD", "OPTIONS"].includes(method);

  if (isMutation) {
    const csrfResponse = await fetch(`${API_ROOT}/auth/csrf`, {
      credentials: "include",
    });
    const csrfData = await csrfResponse.json().catch(() => ({}));
    if (!csrfResponse.ok || !csrfData.csrf_token) {
      throw new Error(csrfData.error || "Could not verify this request. Refresh and try again.");
    }
    headers.set("X-CSRF-Token", csrfData.csrf_token);
  }

  let body = options.body;
  if (body !== undefined && !(body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(body);
  }

  const response = await fetch(`${API_ROOT}${path}`, {
    ...options,
    method,
    headers,
    body,
    credentials: "include",
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error || "The request could not be completed.");
    error.status = response.status;
    throw error;
  }
  return data;
}
