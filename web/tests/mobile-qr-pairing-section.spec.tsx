import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { MobileQrPairingSection } from "../features/settings/components/MobileQrPairingSection";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

afterEach(() => {
  vi.restoreAllMocks();
});

describe("MobileQrPairingSection", () => {
  it("discovers en0 LAN endpoint while excluding TUN, renders scannable URL QR without raw JSON, and revokes devices", async () => {
    let devices = [
      {
        device_id: "dev_1",
        device_name: "iPad Pro",
        device_pubkey_jkt: "a".repeat(64),
        endpoint: "https://my-mac.tail1234.ts.net",
        paired_at: 1700000000,
      },
    ];

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/api/auth/qr-pairing/endpoints")) {
        return new Response(
          JSON.stringify({
            ok: true,
            recommended_endpoint: "http://172.16.235.167:3782",
            frontend_port: 3782,
            candidates: [
              {
                origin: "http://172.16.235.167:3782",
                kind: "lan_en0",
                label: "Wi-Fi LAN (en0)",
                secure_context: {
                  endpoint: "http://172.16.235.167:3782",
                  is_secure_context: false,
                  crypto_subtle_ready: false,
                  microphone_ready: false,
                  tailscale_https: false,
                  transport: "http_lan",
                  warning: "Plain HTTP LAN origins do not provide a browser Secure Context.",
                },
              },
            ],
            tailscale: { running: false, dns_name: "", ipv4: "" },
            wifi_en0_ip: "172.16.235.167",
            tun_hijack_detected: true,
            rejected_tun_ips: ["198.18.0.1"],
            secure_context: {
              endpoint: "http://172.16.235.167:3782",
              is_secure_context: false,
              crypto_subtle_ready: false,
              microphone_ready: false,
              tailscale_https: false,
              transport: "http_lan",
              warning: "Plain HTTP LAN origins do not provide a browser Secure Context.",
            },
          }),
          { status: 200 },
        );
      }
      if (url.includes("/api/auth/qr-pairing/devices/dev_1/revoke") && init?.method === "POST") {
        devices = [];
        return new Response(JSON.stringify({ ok: true, device_id: "dev_1", revoked: true }), {
          status: 200,
        });
      }
      if (url.includes("/api/auth/qr-pairing/devices")) {
        return new Response(JSON.stringify({ ok: true, devices }), { status: 200 });
      }
      if (url.includes("/api/auth/qr-pairing") && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            ok: true,
            pairing_url: "http://172.16.235.167:3782/pair?code=nonce-1234567890abcdef",
            qr_payload: {
              v: 1,
              endpoint: "http://172.16.235.167:3782",
              pair_code: "nonce-1234567890abcdef",
              server_fp: "b".repeat(64),
              expires_at: 1700000060,
            },
            qr_svg: "<svg data-testid='qr'><path d='M0 0h1v1z'/></svg>",
            secure_context: {
              endpoint: "http://172.16.235.167:3782",
              is_secure_context: false,
              crypto_subtle_ready: false,
              microphone_ready: false,
              tailscale_https: false,
              transport: "http_lan",
              warning: "Plain HTTP LAN origins do not provide a browser Secure Context.",
            },
          }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    // Loopback defaultEndpoint must be ignored in favor of discovered en0 LAN IP.
    render(<MobileQrPairingSection defaultEndpoint="http://localhost:8001" />);

    await waitFor(() => {
      expect(screen.getByText("iPad Pro")).toBeInTheDocument();
      expect(screen.getByDisplayValue("http://172.16.235.167:3782")).toBeInTheDocument();
    });

    expect(
      screen.getByText(/Excluded VPN TUN Fake-IP address/),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Secure Context required for mobile voice & crypto.subtle"),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByText("Generate 60s QR code"));
    await waitFor(() => {
      expect(screen.getByRole("img", { name: "Mobile pairing QR code" })).toBeInTheDocument();
      expect(
        screen.getByRole("link", {
          name: "http://172.16.235.167:3782/pair?code=nonce-1234567890abcdef",
        }),
      ).toBeInTheDocument();
    });

    // Ensure raw JSON payload dump was removed
    expect(screen.queryByText(/"pair_code":/)).not.toBeInTheDocument();

    fireEvent.click(screen.getByText("Revoke"));
    await waitFor(() => {
      expect(screen.getByText("No paired mobile devices yet.")).toBeInTheDocument();
    });
  });
});
