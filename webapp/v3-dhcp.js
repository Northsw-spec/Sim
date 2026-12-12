"use strict";
/* v3 DHCP packet-analysis UI. The external service performs all parsing. */
(() => {
  function dhcpReportLines(result) {
    const lines = [
      "DHCP-PCAP · faktisk paketanalys (inte motorverifiering)",
      "SHA-256: " + result.captureSha256,
      "Paketrader: " + result.capturedFrameRecords +
        " · DHCP: " + result.observedDhcpFrames,
      "Klienter: " + result.clients.length +
        " · observerade leaseposter: " + result.observedLeases.length +
        " · avvikelser: " + result.issues.length,
      ""
    ];
    lines.push("KLIENTER");
    for (const client of result.clients) {
      lines.push(client.clientMac +
        " | DISCOVER " + client.discovers + " | OFFER " + client.offers +
        " | REQUEST " + client.requests + " | ACK " + client.acks +
        " | senaste ACK " + (client.lastAckAddress || "ingen") +
        " | annonserad lease t.o.m. " + (client.lastLeaseExpiresSeconds || "okänd") + "s");
    }
    if (!result.clients.length) lines.push("Inga DHCP-paket i inspelningen.");
    lines.push("", "AVVIKELSER");
    if (!result.issues.length) lines.push("Inga av de kontrollerade avvikelserna observerades.");
    for (const issue of result.issues) {
      lines.push("[" + issue.severity.toUpperCase() + "] " + issue.code +
        " | " + issue.timeSeconds + "s | " + issue.clientMac +
        (issue.address ? " | " + issue.address : "") +
        " | " + issue.description);
    }
    lines.push("", "DHCP-PACKET");
    for (const event of result.events) {
      lines.push(event.timeSeconds + "s " + event.messageType.toUpperCase() +
        " | " + event.clientMac + " | xid " + event.xid +
        (event.requestPhase ? " | " + event.requestPhase : "") +
        (event.yiaddr !== "0.0.0.0" ? " | yiaddr " + event.yiaddr : "") +
        (event.ciaddr !== "0.0.0.0" ? " | ciaddr " + event.ciaddr : "") +
        (event.requestedIPv4 ? " | option50 " + event.requestedIPv4 : "") +
        " | " + event.sourceIPv4 + " → " + event.destinationIPv4);
    }
    return lines.join("\n");
  }

  function create({ $, api, statusText }) {
  async function analyzeDhcpFile() {
    const file = $("dhcp-pcap-file").files[0];
    const button = $("dhcp-analyze");
    const report = $("dhcp-report");
    if (!file || file.size < 24 || file.size > 8 * 1024 * 1024) {
      report.textContent = "Välj en giltig PCAP mellan 24 byte och 8 MiB.";
      return;
    }
    const start = $("dhcp-pool-start").value.trim();
    const end = $("dhcp-pool-end").value.trim();
    if (Boolean(start) !== Boolean(end)) {
      report.textContent = "Ange både poolstart och poolslut, eller lämna båda tomma.";
      return;
    }
    button.disabled = true;
    report.textContent = "Läser och analyserar DHCP-paket...";
    try {
      const encoded = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = () => reject(Error("Kunde inte läsa PCAP-filen."));
        reader.onload = () => {
          const value = reader.result;
          if (typeof value !== "string" || !value.includes(";base64,")) {
            reject(Error("PCAP kan inte kodas som base64."));
          } else {
            resolve(value.split(";base64,")[1]);
          }
        };
        reader.readAsDataURL(file);
      });
      const request = {pcapBase64: encoded};
      if (start && end) request.expectedPool = {start, end};
      const response = await api("/api/tools/dhcp-pcap/analyze", request);
      report.textContent = dhcpReportLines(response);
      statusText("DHCP-PCAP analyserad · " + response.observedDhcpFrames +
        " observerade paket · " + response.issues.length + " avvikelser.");
    } catch (error) {
      report.textContent = "DHCP-analys avvisad: " + error.message;
      statusText("DHCP-PCAP kunde inte analyseras.");
    } finally {
      button.disabled = false;
    }
  }
    return analyzeDhcpFile;
  }
  globalThis.SimV3Dhcp = Object.freeze({ formatReport: dhcpReportLines, create });
})();
