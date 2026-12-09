import type {
  EmailAnalysisRequest,
  EmailAnalysisResponse,
  URLAnalysisRequest,
  URLAnalysisResponse,
  NetworkAnalysisRequest,
  NetworkAnalysisResponse,
  NetworkDemoSamplesResponse,
  NetworkBatchResponse,
} from "../types/api";

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ??
  "http://127.0.0.1:8000";

async function request<T>(
  path: string,
  options?: RequestInit,
): Promise<T> {
  const response = await fetch(
    `${API_BASE_URL}${path}`,
    options,
  );

  if (!response.ok) {
    let message = `Request failed with status ${response.status}`;

    try {
      const data = await response.json();

      if (typeof data?.detail === "string") {
        message = data.detail;
      }
    } catch {
      // Keep generic error message.
    }

    throw new Error(message);
  }

  return response.json() as Promise<T>;
}

export async function analyzeEmail(
  payload: EmailAnalysisRequest,
): Promise<EmailAnalysisResponse> {
  return request<EmailAnalysisResponse>(
    "/api/v1/analyze/email",
    {
      method: "POST",

      headers: {
        "Content-Type": "application/json",
      },

      body: JSON.stringify(payload),
    },
  );
}
export async function analyzeURL(
  payload: URLAnalysisRequest,
): Promise<URLAnalysisResponse> {
  return request<URLAnalysisResponse>(
    "/api/v1/analyze/url",
    {
      method: "POST",

      headers: {
        "Content-Type": "application/json",
      },

      body: JSON.stringify(payload),
    },
  );
}
export async function analyzeNetwork(
  payload: NetworkAnalysisRequest,
  signal?: AbortSignal,
): Promise<NetworkAnalysisResponse> {
  return request<NetworkAnalysisResponse>(
    "/api/v1/analyze/network",
    {
      method: "POST",
      signal,
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    },
  );
}


export async function getNetworkDemoSamples(): Promise<NetworkDemoSamplesResponse> {
  return request<NetworkDemoSamplesResponse>(
    "/api/v1/network/demo-samples",
  );
}


export async function analyzeNetworkCSV(
  file: File,
): Promise<NetworkBatchResponse> {
  const formData = new FormData();

  formData.append(
    "file",
    file,
  );

  return request<NetworkBatchResponse>(
    "/api/v1/analyze/network/csv",
    {
      method: "POST",
      body: formData,
    },
  );
}

export async function getNetworkCSVRow(
  file: File,
  rowNumber: number,
  signal?: AbortSignal,
): Promise<NetworkAnalysisRequest> {
  const formData = new FormData();
  formData.append("file", file);

  return request<NetworkAnalysisRequest>(
    `/api/v1/network/csv/row?row_number=${rowNumber}`,
    { method: "POST", body: formData, signal },
  );
}
