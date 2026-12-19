"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ClipboardCopy,
  Loader2,
  QrCode,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import { useTranslation } from "react-i18next";

import {
  SettingRow,
  SettingSection,
  inputClass,
} from "@/components/settings/shared";
import { Toggle } from "@/components/settings/Toggle";
import { apiFetch, apiUrl } from "@/lib/api";
import { copyText } from "@/lib/clipboard";
import {
  evaluateEndpointSecureContext,
  fetchQrPairingEndpoints,
  type QrPairingDiscovery,
  type SecureContextStatus,
} from "@/lib/session-handoff-api";

export interface PairedMobileDevice {
  device_id: string;
  device_name: string;
  device_pubkey_jkt: string;
  endpoint: string;
  created_at: number;
  revoked_at?: number | null;
}

export interface QrPairingPayload {
  v: number;
  endpoint: string;
  pair_code: string;
  server_fp: string;
  expires_at: number;
}

export interface MobileQrPairingSectionProps {
  defaultEndpoint?: string;
}

function isLoopbackEndpoint(raw: string): boolean {
  try {
    const host = new URL(raw).hostname.toLowerCase();
    return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  } catch {
    return false;
  }
}

export function MobileQrPairingSection({
  defaultEndpoint = "",
}: MobileQrPairingSectionProps) {
  const { t } = useTranslation();
  const initialEndpoint =
    defaultEndpoint && !isLoopbackEndpoint(defaultEndpoint) ? defaultEndpoint : "";
  const [endpoint, setEndpoint] = useState(initialEndpoint);
  const [discovery, setDiscovery] = useState<QrPairingDiscovery | null>(null);
  const [allowPrivateOverlay, setAllowPrivateOverlay] = useState(true);
  const [deviceLabel, setDeviceLabel] = useState("Mobile Companion");
  const [qrPayload, setQrPayload] = useState<QrPairingPayload | null>(null);
  const [pairingUrl, setPairingUrl] = useState("");
  const [qrSvg, setQrSvg] = useState("");
  const [serverSecureContext, setServerSecureContext] =
    useState<SecureContextStatus | null>(null);
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [devices, setDevices] = useState<PairedMobileDevice[]>([]);
  const [busy, setBusy] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  useEffect(() => {
    let cancelled = false;
    async function loadDiscovery() {
      const data = await fetchQrPairingEndpoints();
      if (cancelled || !data) return;
      setDiscovery(data);
      if (data.recommended_endpoint) {
        setEndpoint((current) => {
          const trimmed = current.trim();
          return !trimmed || isLoopbackEndpoint(trimmed)
            ? data.recommended_endpoint
            : current;
        });
      }
    }
    void loadDiscovery();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    async function loadDevices() {
      try {
        const res = await apiFetch(apiUrl("/api/auth/qr-pairing/devices"));
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as { devices?: PairedMobileDevice[] };
        if (!cancelled && Array.isArray(data.devices)) {
          setDevices(data.devices);
        }
      } catch {
        // Keep current list on transient network error
      }
    }
    void loadDevices();
    return () => {
      cancelled = true;
    };
  }, [reloadNonce]);

  const effectiveSecureContext = useMemo(() => {
    const trimmed = endpoint.trim();
    if (
      serverSecureContext &&
      qrPayload &&
      trimmed === qrPayload.endpoint
    ) {
      return serverSecureContext;
    }
    return evaluateEndpointSecureContext(trimmed);
  }, [endpoint, qrPayload, serverSecureContext]);

  const handleGenerate = useCallback(async () => {
    const target = endpoint.trim();
    if (!target) {
      setError(t("Enter a reachable gateway URL before generating a pairing code."));
      return;
    }
    setBusy(true);
    setError(null);
    setCopiedUrl(false);
    try {
      const res = await apiFetch(apiUrl("/api/auth/qr-pairing"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          endpoint: target,
          allow_private_overlay: allowPrivateOverlay,
          device_label: deviceLabel.trim() || "Mobile Companion",
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        pairing_url?: string;
        qr_payload?: QrPairingPayload;
        qr_svg?: string;
        secure_context?: SecureContextStatus;
        detail?: string;
      };
      if (!res.ok || !data.qr_payload) {
        setError(data.detail || t("Failed to generate mobile pairing code."));
        return;
      }
      const resolvedUrl =
        data.pairing_url ||
        `${data.qr_payload.endpoint.replace(/\/+$/, "")}/pair?code=${encodeURIComponent(data.qr_payload.pair_code)}`;
      setQrPayload(data.qr_payload);
      setPairingUrl(resolvedUrl);
      setQrSvg(typeof data.qr_svg === "string" ? data.qr_svg : "");
      setServerSecureContext(data.secure_context ?? null);
      setReloadNonce((n) => n + 1);
    } catch {
      setError(t("Failed to generate mobile pairing code."));
    } finally {
      setBusy(false);
    }
  }, [allowPrivateOverlay, deviceLabel, endpoint, t]);

  const handleCopyPairingUrl = useCallback(async () => {
    if (!pairingUrl) return;
    try {
      await copyText(pairingUrl);
      setCopiedUrl(true);
    } catch {
      setError(t("Failed to copy pairing link."));
    }
  }, [pairingUrl, t]);

  const handleRevoke = useCallback(
    async (deviceId: string) => {
      setRevokingId(deviceId);
      setError(null);
      try {
        const res = await apiFetch(
          apiUrl(`/api/auth/qr-pairing/devices/${encodeURIComponent(deviceId)}/revoke`),
          { method: "POST" },
        );
        if (!res.ok) {
          setError(t("Failed to revoke paired device."));
          return;
        }
        setReloadNonce((n) => n + 1);
      } catch {
        setError(t("Failed to revoke paired device."));
      } finally {
        setRevokingId(null);
      }
    },
    [t],
  );

  return (
    <SettingSection
      title={t("Mobile QR pairing")}
      description={t(
        "Generate a 60-second burn-after-use QR code to bind a mobile client over HTTPS, Tailscale, or a private overlay network.",
      )}
    >
      <div className="space-y-4 py-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label
              className="mb-1.5 block text-[13px] font-medium"
              htmlFor="qr-pairing-endpoint"
            >
              {t("Gateway URL for mobile")}
            </label>
            <input
              id="qr-pairing-endpoint"
              type="text"
              className={inputClass}
              value={endpoint}
              placeholder={t("https://my-mac.tailnet.ts.net")}
              onChange={(event) => setEndpoint(event.target.value)}
            />
          </div>
          <div>
            <label
              className="mb-1.5 block text-[13px] font-medium"
              htmlFor="qr-pairing-device-label"
            >
              {t("Device label")}
            </label>
            <input
              id="qr-pairing-device-label"
              type="text"
              className={inputClass}
              value={deviceLabel}
              placeholder={t("iPad or phone name")}
              onChange={(event) => setDeviceLabel(event.target.value)}
            />
          </div>
        </div>

        {discovery && discovery.candidates.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 text-[11.5px]">
            <span className="font-medium text-[var(--muted-foreground)]">
              {t("Detected endpoints")}:
            </span>
            {discovery.candidates.map((candidate) => {
              const active = endpoint.trim() === candidate.origin;
              return (
                <button
                  key={candidate.origin}
                  type="button"
                  onClick={() => setEndpoint(candidate.origin)}
                  className={`rounded-md border px-2 py-1 font-mono transition-colors ${
                    active
                      ? "border-[var(--primary)] bg-[var(--primary)]/10 text-[var(--foreground)]"
                      : "border-[var(--border)] text-[var(--muted-foreground)] hover:border-[var(--ring)]"
                  }`}
                >
                  {candidate.label}: {candidate.origin}
                </button>
              );
            })}
          </div>
        )}

        {discovery?.tun_hijack_detected && discovery.rejected_tun_ips.length > 0 && (
          <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12px] text-amber-800 dark:text-amber-200">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
            <span>
              {t("Excluded VPN TUN Fake-IP address ({{ips}}) from mobile recommendations.", {
                ips: discovery.rejected_tun_ips.join(", "),
              })}
            </span>
          </div>
        )}

        {endpoint.trim() && (
          <div
            className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-[12px] ${
              effectiveSecureContext.is_secure_context &&
              effectiveSecureContext.transport === "https"
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200"
                : "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200"
            }`}
          >
            {effectiveSecureContext.is_secure_context &&
            effectiveSecureContext.transport === "https" ? (
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
            ) : (
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
            )}
            <div className="space-y-0.5">
              <p className="font-medium">
                {effectiveSecureContext.is_secure_context &&
                effectiveSecureContext.transport === "https"
                  ? t("HTTPS / Tailscale voice & WebCrypto ready")
                  : t("Secure Context required for mobile voice & crypto.subtle")}
              </p>
              {effectiveSecureContext.warning ? (
                <p className="text-[11.5px] opacity-90">
                  {effectiveSecureContext.warning}
                </p>
              ) : null}
            </div>
          </div>
        )}

        <SettingRow
          title={t("Allow Tailscale and private LAN overlay")}
          description={t(
            "Permit CGNAT (100.64.0.0/10), *.ts.net, and RFC1918 endpoints for self-hosted personal gateways.",
          )}
          control={
            <Toggle
              checked={allowPrivateOverlay}
              onChange={setAllowPrivateOverlay}
            />
          }
        />

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleGenerate()}
            className="inline-flex items-center gap-2 rounded-lg border border-[var(--border)] bg-[var(--card)] px-3.5 py-2 text-[12.5px] font-medium text-[var(--foreground)] transition-colors hover:border-[var(--ring)] disabled:opacity-50"
          >
            {busy ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden />
            ) : qrPayload ? (
              <RefreshCw className="h-3.5 w-3.5" aria-hidden />
            ) : (
              <QrCode className="h-3.5 w-3.5" aria-hidden />
            )}
            {qrPayload ? t("Regenerate 60s QR code") : t("Generate 60s QR code")}
          </button>
        </div>

        {error && (
          <p role="alert" className="text-[12px] text-red-600 dark:text-red-400">
            {error}
          </p>
        )}

        {qrPayload && pairingUrl && (
          <div className="flex flex-col gap-3 rounded-xl border border-[var(--border)] bg-[var(--card)] p-4 sm:flex-row sm:items-center">
            {qrSvg ? (
              <div
                className="h-[144px] w-[144px] shrink-0 rounded-md bg-white p-1.5 [&_svg]:h-full [&_svg]:w-full"
                dangerouslySetInnerHTML={{ __html: qrSvg }}
                role="img"
                aria-label={t("Mobile pairing QR code")}
              />
            ) : null}
            <div className="min-w-0 flex-1 space-y-2 text-[12px] text-[var(--muted-foreground)]">
              <p className="font-medium text-[var(--foreground)]">
                {t("Valid for 60 seconds and burned on first scan.")}
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <a
                  href={pairingUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="break-all font-mono text-[11.5px] text-[var(--primary)] underline"
                >
                  {pairingUrl}
                </a>
                <button
                  type="button"
                  onClick={() => void handleCopyPairingUrl()}
                  className="inline-flex shrink-0 items-center gap-1 rounded-md border border-[var(--border)] px-2 py-1 text-[11px] font-medium text-[var(--foreground)] hover:bg-[var(--background)]"
                >
                  <ClipboardCopy className="h-3 w-3" aria-hidden />
                  {copiedUrl ? t("Copied") : t("Copy link")}
                </button>
              </div>
              <p className="font-mono text-[10.5px]">
                {t("Server fingerprint")}: {qrPayload.server_fp.slice(0, 16)}…
              </p>
            </div>
          </div>
        )}

        <div className="space-y-2 pt-2">
          <h4 className="text-[12.5px] font-semibold text-[var(--foreground)]">
            {t("Paired mobile devices")}
          </h4>
          {devices.length === 0 ? (
            <p className="text-[12px] text-[var(--muted-foreground)]">
              {t("No paired mobile devices yet.")}
            </p>
          ) : (
            <ul className="space-y-2">
              {devices.map((device) => (
                <li
                  key={device.device_id}
                  className="flex items-center justify-between gap-3 rounded-lg border border-[var(--border)] px-3 py-2 text-[12px]"
                >
                  <div className="min-w-0">
                    <p className="truncate font-medium text-[var(--foreground)]">
                      {device.device_name || device.device_id}
                    </p>
                    <p className="truncate font-mono text-[11px] text-[var(--muted-foreground)]">
                      {device.endpoint}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={revokingId === device.device_id}
                    onClick={() => void handleRevoke(device.device_id)}
                    className="inline-flex shrink-0 items-center gap-1 rounded-md border border-red-300 px-2.5 py-1 text-[11px] font-medium text-red-700 hover:bg-red-50 disabled:opacity-50 dark:border-red-800 dark:text-red-300 dark:hover:bg-red-950"
                  >
                    <ShieldOff className="h-3 w-3" aria-hidden />
                    {t("Revoke")}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </SettingSection>
  );
}
