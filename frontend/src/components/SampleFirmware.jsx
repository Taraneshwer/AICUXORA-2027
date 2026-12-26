import React from "react";
import { href } from "../hooks/useHashRoute.js";
import { Section } from "./ui/layout.jsx";

const OPENWRT = "https://downloads.openwrt.org/releases";
const IOTGOAT = "https://github.com/OWASP/IoTGoat/releases/download/v1.0/IoTGoat-x86.img.gz";

/** Public images on their publishers' own servers. Results were measured with this scanner on 25 December 2026. */
const PAIRS = [
  {
    title: "Find what was planted",
    about: "A clean OpenWrt release against OWASP IoTGoat, a deliberately vulnerable system built on it.",
    files: [
      ["Original", "OpenWrt 18.06.2, x86", "7 MB", `${OPENWRT}/18.06.2/targets/x86/generic/openwrt-18.06.2-x86-generic-combined-squashfs.img.gz`],
      ["Updated", "IoTGoat, x86", "9 MB", IOTGOAT],
    ],
    expect: "Score 91 to 100. 23 new findings, including a Telnet service, a default root password and a possible backdoor shell.",
  },
  {
    title: "Check a router update",
    about: "TP-Link Archer C7 v2, an old release against a newer one.",
    files: [
      ["Original", "OpenWrt 19.07.10", "4 MB", `${OPENWRT}/19.07.10/targets/ath79/generic/openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin`],
      ["Updated", "OpenWrt 23.05.5", "6 MB", `${OPENWRT}/23.05.5/targets/ath79/generic/openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin`],
    ],
    expect: "Score 91 to 53. 26 findings resolved, 5 new, 40 remaining.",
  },
  {
    title: "Check a PC gateway update",
    about: "The 64-bit PC build, an old release against a newer one.",
    files: [
      ["Original", "OpenWrt 19.07.10, x86-64", "7 MB", `${OPENWRT}/19.07.10/targets/x86/64/openwrt-19.07.10-x86-64-combined-squashfs.img.gz`],
      ["Updated", "OpenWrt 23.05.5, x86-64", "10 MB", `${OPENWRT}/23.05.5/targets/x86/64/openwrt-23.05.5-x86-64-generic-squashfs-combined.img.gz`],
    ],
    expect: "Score 91 to 53. 26 findings resolved, 7 new, 42 remaining.",
  },
];

const SINGLES = [
  ["OpenIPC, IP camera (GK7205V200)", "7 MB", "https://github.com/OpenIPC/firmware/releases/download/latest/openipc.gk7205v200-nor-lite-split.tgz", "Score 79 for the 25 December build. This link always gives the newest build, so the result can change."],
  ["DVRF v0.3, deliberately vulnerable router", "8 MB", "https://raw.githubusercontent.com/praetorian-inc/DVRF/master/Firmware/DVRF_v03.bin", "Score 58."],
];

function FileLink({ url, children }) {
  return (
    <a href={url} target="_blank" rel="noreferrer" className="link">
      {children}
    </a>
  );
}

export default function SampleFirmware({ comparisons = [] }) {
  const saved = (pair) =>
    comparisons.find((c) => !c.mine && pair.files.every(([, , , url], i) => url.endsWith(`/${i ? c.updated_filename : c.original_filename}`)));
  return (
    <Section
      title="Sample firmware to try"
      note="Download a file, then scan it above. To compare, scan both files of a pair, then open Compare. The links go to the publishers' own servers."
    >
      <div className="grid gap-x-10 border-t border-ink lg:grid-cols-2">
        {PAIRS.map((pair) => (
          <div key={pair.title} className="border-b border-rule py-3">
            <h3>{pair.title}</h3>
            <p className="text-sm text-ink-2">{pair.about}</p>
            <ul className="mt-1.5 space-y-0.5 text-sm">
              {pair.files.map(([role, name, size, url]) => (
                <li key={url}>
                  <span className="inline-block w-16 text-ink-2">{role}</span>
                  <FileLink url={url}>{name}</FileLink> <span className="text-ink-2">{size}</span>
                </li>
              ))}
            </ul>
            <p className="mt-1.5 text-sm">
              {pair.expect}{" "}
              {saved(pair) && (
                <a href={href("compare", saved(pair).id)} className="link">
                  Open the saved result
                </a>
              )}
            </p>
          </div>
        ))}
        <div className="border-b border-rule py-3">
          <h3>Scan a single image</h3>
          <ul className="mt-1.5 space-y-1.5 text-sm">
            {SINGLES.map(([name, size, url, expect]) => (
              <li key={url}>
                <FileLink url={url}>{name}</FileLink> <span className="text-ink-2">{size}</span>
                <p>{expect}</p>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </Section>
  );
}
