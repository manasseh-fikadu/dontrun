// Copyright 2026 Aldian Fazrihady
// Modifications copyright 2026 the dontrun authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Known Contagious Interview infrastructure. Converted from `src/dontrun/indicators.py`.
//! Entries stay defanged, so dontrun doesn't flag its own source.

pub static DOMAINS: &[(&str, &str)] = &[
    (
        "ledgeroom[.]org",
        "Fake company site that delivered a zip with a git hook dropper",
    ),
    (
        "astrabytesyncs[.]com",
        "Fake company domain used in job lures",
    ),
    (
        "astrabytesync[.]com",
        "Fake company domain used in job lures",
    ),
    ("kiggla[.]com", "Fake company used in screening calls"),
    (
        "stackmatch[.]space",
        "Clone of a hiring site used as a front",
    ),
    (
        "hiregraph[.]space",
        "Clone of a hiring site used as a front",
    ),
    ("goapplyjob[.]online", "Fake job platform"),
    ("crewjobs[.]app", "Fake job platform"),
    ("amazingcoding[.]ai", "Fake coding platform"),
    ("steadystake[.]org", "Fake crypto presale site"),
    ("primeworksllc[.]org", "Fake company site"),
    ("ktopsoft[.]com", "Fake development shop"),
    ("lavendarsolution[.]com", "Fake staffing company"),
    ("web-boxes[.]com", "Domain tied to a fake resume service"),
    (
        "theeverythingagency[.]com",
        "Domain tied to a fake marketing workspace",
    ),
    ("jisheng[.]io", "Shell company site tied to the campaign"),
    ("davidwong[.]pro", "Fake developer portfolio"),
    ("aleksandar[.]my", "Fake developer portfolio"),
    ("resumate[.]app", "Fake job automation site"),
    (
        "srv419966518[.]host",
        "Attacker server name found in a lure's git history",
    ),
    (
        "vscode-check-mo4-ten[.]vercel[.]app",
        "Payload host for a VS Code folder-open task",
    ),
    (
        "apigoogle-ashen[.]vercel[.]app",
        "Payload host for a VS Code folder-open task",
    ),
];

pub static ADDRESSES: &[(&str, &str)] = &[
    (
        "13.141.18[.]63",
        "Staging server in the Upwork sample (/files/425/425m), 2026-12-22",
    ),
    (
        "84.200.33[.]163",
        "Staging server for stage 1 and 2 payloads (/302/302m)",
    ),
    (
        "104.234.94[.]198",
        "BeaverTail and InvisibleFerret command server",
    ),
    (
        "107.182.130[.]226",
        "BeaverTail and InvisibleFerret fallback command server",
    ),
    (
        "213.173.111[.]184",
        "Command server for a crypto clipboard stealer",
    ),
];

pub static STRINGS: &[(&str, &str)] = &[
    (
        "greatero[]ps-f8d8b",
        "Firebase project behind a fake company site",
    ),
    (
        "compan[]y-cc843",
        "Firebase hosting site behind a fake company site",
    ),
    (
        "41439da2-fd11-80ba[]-96b2-f33e4f221461",
        "Notion page that served a lure zip",
    ),
    (
        "41439da2fd1180ba[]96b2f33e4f221461",
        "Notion page that served a lure zip",
    ),
    (
        "15a39da2-fd11-8179[]-ac80-0003c5c33f58",
        "Notion workspace that served a lure zip",
    ),
    (
        "thread-mo[]llusk-04b",
        "Notion workspace that served a lure zip",
    ),
    (
        "StoragePlatfor[]mDiagnosticsLab",
        "Install folder of a crypto clipboard stealer",
    ),
    (
        "TMpR4viF4xPeMAcgY[]DoF57ECAaDPpj1oXs",
        "TRON wallet used as a dead drop for the next stage",
    ),
    (
        "0x2daeeefb925fc00df10[]d928b079daaed07caf037",
        "BSC wallet used as a dead drop",
    ),
];

pub static FILE_HASHES: &[(&str, &str)] = &[
    (
        "9b92ca76ba12166be5b74c80711cd2a6d088da23bac051b9058b3cadae4130b1",
        "Lure zip with a post-checkout dropper",
    ),
    (
        "d03934e0ff384c64bdefa941a8060586b4dad269394dbe9def32cc2cbd889846",
        "parser.js, a loader that reads its next stage from TRON and BSC",
    ),
    (
        "a7fe61e2921e2aac65c75fadb72a8994f3e7386e73c7e089f3404d41cc35a935",
        "install.ps1, a PowerShell dropper",
    ),
    (
        "68ec1e12fa8a5c11f71b7cf84e946d76093db62947928f4eec3ee381962e0080",
        "Advanced.dat, an encrypted PowerShell stage",
    ),
    (
        "7fe030f12518b0e9041eed0048016a382cf4687660f9ad11b103fb07242e116c",
        "Base.dat, a Windows persistence watchdog",
    ),
    (
        "f4c07d6865bbfccb11fb0f80ece4c1653d43dc8d2b812a5a3c3de6ab500bfbd0",
        "Updated.dat, a crypto clipboard stealer",
    ),
    (
        "1f72c0b96b60917a137588151092b164aff22778ab1e34dc81aad761bd25aabb",
        "env.conf, an encrypted command server config",
    ),
];

pub fn refang(value: &str) -> String {
    value.replace("[.]", ".").replace("[]", "")
}
