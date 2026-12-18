# zk-eudi-wallet

An Ethereum wallet whose owner is a person rather than a private key. The holder
opens it by presenting the PID (person identification data) from their EUDI
wallet, and every transfer is authorised by a fresh presentation. The browser
turns the presentation into a zero-knowledge proof (Noir / UltraHonk), and an
ERC-4337 smart account verifies that proof on chain. The chain never sees a
name, a document, a signature or a public key of the holder.

```
EUDI wallet ─► Noir circuit (browser) ─► UserOperation ─► bundler ─► EntryPoint v0.8
                                                                         │
                                                                 ZkEudiSmartAccount
                                                                 └─ HonkVerifier.verify(...)
```

## Repository structure

| Folder | Component |
| --- | --- |
| `eudi_zkp/` | The Noir circuit. Proves that a certified PID issuer signed the holder's credential, that it opens this account, and that the holder's wallet approved this exact operation. |
| `packages/proof-inputs/` | Shared JavaScript library (`@zk-eudi/proof-inputs`): SD-JWT parsing, the public-input layout, Poseidon2 and the circuit witness. Used by the prover, the tests and the scripts. |
| `blockchain/` | Hardhat 3 workspace (`@zk-eudi/blockchain`): the Solidity contracts, deploy and benchmark scripts, and the test suite. |
| `frontend/` | The wallet web app (Vite, React, viem). Talks to the EUDI wallet over the W3C Digital Credentials API and proves in the browser. |
| `explorer/` | A read-only chain viewer for demos. Shows every transaction and decodes this project's operations. |
| `eudi-app-android-wallet-ui/` | The EUDI reference wallet for Android, patched so it trusts this project's development relying party. |
| `scripts/` | Starts and stops the local development stack. |
| `benchmark/` | Python scripts that turn benchmark CSVs into figures. |

The parts you are most likely to open:

```
.
├── eudi_zkp/
│   └── src/main.nr                   the circuit (9 public inputs)
├── packages/proof-inputs/index.js    input formats shared by prover, tests and scripts
├── blockchain/
│   ├── contracts/
│   │   ├── ZkEudiSmartAccount.sol    ERC-4337 account: a ZK proof instead of ECDSA
│   │   ├── ZkEudiAccountFactory.sol  CREATE2 factory; salt = identity commitment
│   │   ├── ZkEudiPaymaster.sol       pays gas, so accounts never need funding
│   │   ├── TrustAnchorRegistry.sol   trusted CAs and verified issuer keys
│   │   ├── ZkEudiDirectWallet.sol    the same checks without ERC-4337 (benchmark baseline)
│   │   ├── lib/                      public-input layout, X.509 and SHA-384 verification
│   │   ├── verifiers/                proof verifiers (HonkVerifier.sol is generated)
│   │   └── test/                     test-only contracts and benchmark baselines
│   ├── scripts/                      deploy, account and issuer tools, benchmarks
│   ├── test/                         end-to-end, crypto and public-input tests
│   ├── pem/                          certificates of the trusted PID issuer CAs
│   └── deployments/                  deployed addresses per chain id
├── frontend/
│   ├── src/                          the wallet app (wallet/ holds the UI-free logic)
│   └── vite-plugins/                 dev-server-only endpoints
├── explorer/src/                     chain watcher, decoding and UI
├── eudi-app-android-wallet-ui/       the reference wallet (Android, Gradle)
├── scripts/                          dev-node.mjs, dev-stack.mjs, dev-stack-stop.mjs
└── benchmark/                        plot.py, device_traces.py
```

## Prerequisites

| Tool | Version | Used for |
| --- | --- | --- |
| [Node.js](https://nodejs.org/) | 22 or later | everything JavaScript |
| [Nargo](https://noir-lang.org/docs/) | exactly 1.0.0-beta.26 | compiling the circuit |
| [Foundry](https://getfoundry.sh/) (Anvil) | recent | the local chain |
| [Docker](https://www.docker.com/) | recent | the ERC-4337 bundler (optional) |
| Python 3 with `matplotlib` | | benchmark figures (optional) |
| [Android Studio](https://developer.android.com/studio) (Android SDK, JDK 17+) | recent | building the EUDI wallet (optional) |

Install Nargo with:

```bash
curl -L https://raw.githubusercontent.com/noir-lang/noirup/main/install | bash
noirup --version 1.0.0-beta.26
```

**On Windows**, Nargo has no Windows build: install Nargo and Foundry inside
WSL. Everything else runs natively on Windows. Run `npm install` from Windows
only, never from both Windows and WSL.

## Build and test

Run these from the repository root.

1. Install the dependencies of all workspaces:

   ```bash
   npm install
   ```

2. Compile the circuit. This writes `eudi_zkp/target/eudi_zkp.json`. The first
   run downloads two Noir libraries, so it needs network access.

   ```bash
   npm run circuit:compile
   ```

   On Windows, run this step through WSL instead:

   ```bash
   wsl bash -lc "cd eudi_zkp && nargo compile"
   ```

3. Generate the Solidity verifier from the compiled circuit
   (`blockchain/contracts/verifiers/HonkVerifier.sol`):

   ```bash
   npm run circuit:verifier
   ```

4. Compile the contracts:

   ```bash
   npm run contracts:build
   ```

5. Run the tests. The contract suite generates a credential, proves it with the
   real circuit and sends it through a real EntryPoint, so it takes a minute or two.

   ```bash
   npm test
   npm run typecheck
   ```

Repeat steps 2 to 4 whenever you change the circuit.

## Run the app locally

The local stack needs two terminals.

1. Start the local chain (Anvil on port 8545, chain id 31337). On Windows this
   starts Anvil inside WSL and checks that Windows can reach it.

   ```bash
   npm run dev:node
   ```

2. In a second terminal, start everything else:

   ```bash
   npm run dev:stack
   ```

   This deploys and configures the contracts, writes `frontend/.env.local`,
   starts the Voltaire bundler in Docker, and starts the wallet frontend.

| Service | Address |
| --- | --- |
| Wallet frontend | http://localhost:3000 |
| Bundler | http://127.0.0.1:4337/rpc |
| Chain (Anvil) | http://127.0.0.1:8545 |

To watch the chain, start the explorer in a third terminal. It finds the
current deployment on its own.

```bash
npm run explorer          # http://localhost:31000
```

Ctrl-C in the `dev:stack` terminal stops the frontend and the bundler; the
chain keeps running. If that terminal was closed instead, clean up with
`npm run dev:stack:stop`.

Useful options:

- `npm run dev:stack:no-bundler` skips Docker. The wallet still opens, but
  sending a transfer needs the bundler.
- `npm run dev:stack -- --no-web` starts everything except the frontend.
- `docker logs -f zk-eudi-bundler` follows the bundler's log.

To run the frontend without the stack, copy `frontend/.env.example` to
`frontend/.env.local`, fill in the addresses from
`blockchain/deployments/<chainId>.json`, and run `npm run dev`.

### WSL2 networking

On Windows, Anvil runs inside WSL2 and Windows reaches it through WSL2's
localhost forwarding. If `http://127.0.0.1:8545` does not answer from Windows,
`dev:stack` falls back to the WSL2 address, which works for the desktop browser
but not for an Android device (`adb reverse` can only forward to `127.0.0.1`).

The usual cause is Windows' ephemeral port range covering the stack's ports.
Check it with `netsh int ipv4 show dynamicport tcp`. If the range includes 3000,
4337 or 8545, reserve them in an Administrator prompt while nothing is
listening on them:

```powershell
netsh int ipv4 add excludedportrange protocol=tcp startport=3000 numberofports=1
netsh int ipv4 add excludedportrange protocol=tcp startport=4337 numberofports=1
netsh int ipv4 add excludedportrange protocol=tcp startport=8545 numberofports=1
```

Other fixes: `wsl --shutdown` and restart, or set `networkingMode=mirrored`
under `[wsl2]` in `%UserProfile%\.wslconfig`.

## Use it with a real EUDI wallet (optional)

The tests use a generated credential. To open the wallet with a real PID you
need the reference wallet from `eudi-app-android-wallet-ui/`. It is the
[upstream wallet](https://github.com/eu-digital-identity-wallet/eudi-app-android-wallet-ui)
with one change: its relying-party trust store (`WalletCoreConfigImpl.kt` in
`core-logic/src/demo` and `core-logic/src/dev`) trusts the seven PID Issuer CAs
and this project's development CA.

### Making the wallet trust the development relying party

The wallet only accepts a presentation request signed by a relying party it
trusts. The frontend's dev server signs each request with the key in
`frontend/.dev-rp-key.json`, and the wallet checks it against its bundled CAs.

| File | What it is |
| --- | --- |
| `frontend/.dev-rp-key.json` | the dev relying party's private key, its certificate and its CA |
| `frontend/.dev-rp-ca.pem` | that CA as PEM |
| `eudi-app-android-wallet-ui/resources-logic/src/main/res/raw/zk_eudi_dev_rp_ca.pem` | the same CA, bundled into the wallet |
| `…/res/raw/pidissuerca02_*.pem` | the PID Issuer CAs, identical to `blockchain/pem/` |

`zk_eudi_dev_rp_ca.pem` must be the same certificate as `frontend/.dev-rp-ca.pem`.
Both files are `.gitignore`d in this project. If `.dev-rp-key.json` is missing,
the dev server creates a new key and CA on the first request. The wallet then
rejects requests with "Untrusted x5c" until you copy the new CA into the wallet
and rebuild it:

```bash
cp frontend/.dev-rp-ca.pem eudi-app-android-wallet-ui/resources-logic/src/main/res/raw/zk_eudi_dev_rp_ca.pem
```

### Steps

1. Build and install the wallet. Open `eudi-app-android-wallet-ui/` in Android
   Studio and run the `demo` flavour, or from that folder:

   ```bash
   ./gradlew :app:installDemoDebug
   ```

   Then complete the wallet's onboarding and get a PID from the reference issuer.
2. With the device or emulator attached, run `npm run dev:node` and
   `npm run dev:stack`. The stack forwards ports 3000, 8545 and 4337 to the
   device with `adb reverse`.
3. Open **http://localhost:3000** in Chrome on the device. Use `localhost`, not
   `10.0.2.2`: only localhost counts as a secure context.

The first presentation from a new issuer registers that issuer on chain
automatically.

## Deploy to Sepolia

Store the RPC URL and deployer key in Hardhat's keystore, then deploy:

```bash
cd blockchain
npx hardhat keystore set SEPOLIA_RPC_URL
npx hardhat keystore set SEPOLIA_PRIVATE_KEY
cd ..
npm run deploy:sepolia
```

Then set `VITE_BUNDLER_URL` in `frontend/.env.local` to a bundler for Sepolia,
and set `VITE_ACCOUNT_FACTORY` and `VITE_TRUST_REGISTRY` to the deployed addresses.

## Benchmarks

The benchmark scripts run from `blockchain/` and write CSV files to
`benchmark/results/`. Each script's header comment lists its options.

```bash
cd blockchain
npx hardhat run scripts/benchmark.ts        # gas and timing of each wallet variant
npx hardhat run scripts/compare.ts          # cost against other signature schemes
npx hardhat run scripts/prover-profile.ts   # proving time and memory
cd ..
python benchmark/plot.py                    # CSVs -> benchmark/figures/
```

`compare.ts` also needs the extra verifiers: `npm run gen:verifier:bench --workspace @zk-eudi/blockchain`.

## npm scripts

| Command | What it does |
| --- | --- |
| `npm run circuit:compile` | compile the Noir circuit |
| `npm run circuit:verifier` | generate `HonkVerifier.sol` from the circuit |
| `npm run contracts:build` | compile the Solidity contracts |
| `npm test` | contract tests and frontend tests |
| `npm run typecheck` | type-check the blockchain, frontend and explorer |
| `npm run dev:node` | start the local chain |
| `npm run dev:stack` | deploy, then start the bundler and the frontend |
| `npm run dev:stack:stop` | stop what `dev:stack` left running |
| `npm run dev` | the frontend on its own |
| `npm run explorer` | the chain explorer |
| `npm run register:issuer` | register a credential issuer on the local chain |
| `npm run deploy:sepolia` | deploy the contracts to Sepolia |
