import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { ethers } from 'ethers';
import { loadLocalEnv } from '../lib/env.mjs';

loadLocalEnv();

const BASE_SEPOLIA_RPC = process.env.BASE_SEPOLIA_RPC_URL || 'https://sepolia.base.org';
const PRIMUS_BASE_SEPOLIA_VERIFIER = '0xCE7cefB3B5A7eB44B59F60327A53c9Ce53B0afdE';
const SOL_PATH = path.join(process.cwd(), 'contracts', 'VulnStampRegistry.sol');

function compileWithSolc() {
  const solcBins = ['/usr/local/bin/solc', '/opt/homebrew/bin/solc', 'solc'];
  let solcCmd = null;
  for (const bin of solcBins) {
    try {
      execFileSync(bin, ['--version'], { stdio: 'ignore' });
      solcCmd = bin;
      break;
    } catch {}
  }
  if (!solcCmd) {
    throw new Error('solc not found. Use `forge create` (Foundry) or install solc.');
  }

  const input = {
    language: 'Solidity',
    sources: {
      'VulnStampRegistry.sol': {
        content: fs.readFileSync(SOL_PATH, 'utf8')
      }
    },
    settings: {
      optimizer: { enabled: true, runs: 200 },
      outputSelection: {
        '*': {
          '*': ['abi', 'evm.bytecode.object']
        }
      }
    }
  };

  const outRaw = execFileSync(solcCmd, ['--standard-json'], {
    input: JSON.stringify(input),
    encoding: 'utf8',
    maxBuffer: 20 * 1024 * 1024
  });
  const out = JSON.parse(outRaw);
  const errs = (out.errors || []).filter((e) => e.severity === 'error');
  if (errs.length > 0) {
    throw new Error(errs.map((e) => e.formattedMessage).join('\n'));
  }

  const artifact = out.contracts['VulnStampRegistry.sol'].VulnStampRegistry;
  return {
    abi: artifact.abi,
    bytecode: '0x' + artifact.evm.bytecode.object
  };
}

function formatAttestationTuple(att) {
  return {
    recipient: att.recipient,
    request: {
      url: String(att.request.url || ''),
      header:
        typeof att.request.header === 'string'
          ? att.request.header
          : JSON.stringify(att.request.header || ''),
      method: String(att.request.method || 'GET'),
      body:
        typeof att.request.body === 'string'
          ? att.request.body
          : JSON.stringify(att.request.body || '')
    },
    reponseResolve: (att.reponseResolve || []).map((r) => ({
      keyName: String(r.keyName ?? ''),
      parseType: String(r.parseType ?? ''),
      parsePath: String(r.parsePath ?? '')
    })),
    data: typeof att.data === 'string' ? att.data : JSON.stringify(att.data || ''),
    attConditions:
      typeof att.attConditions === 'string'
        ? att.attConditions
        : JSON.stringify(att.attConditions || ''),
    timestamp: Number(att.timestamp),
    additionParams:
      typeof att.additionParams === 'string'
        ? att.additionParams
        : JSON.stringify(att.additionParams || ''),
    attestors: (att.attestors || []).map((a) => ({
      attestorAddr: a.attestorAddr,
      url: String(a.url || '')
    })),
    signatures: att.signatures
  };
}

async function main() {
  const pk = (process.env.DEPLOYER_PRIVATE_KEY || '').trim();
  if (!pk) {
    console.error(
      '\nMissing DEPLOYER_PRIVATE_KEY in .env (needs a Base Sepolia testnet wallet with ~0.0005 ETH).\n' +
        'Add `DEPLOYER_PRIVATE_KEY=0x...` to .env and re-run: npm run deploy:base-sepolia\n'
    );
    process.exit(1);
  }

  console.log('1/4 Compiling contracts/VulnStampRegistry.sol with solc...');
  const { abi, bytecode } = compileWithSolc();

  const provider = new ethers.providers.JsonRpcProvider(BASE_SEPOLIA_RPC);
  const wallet = new ethers.Wallet(pk, provider);
  const bal = await wallet.getBalance();
  console.log(`2/4 Deployer: ${wallet.address} | Balance: ${ethers.utils.formatEther(bal)} ETH`);
  if (bal.isZero()) {
    throw new Error(
      `Wallet ${wallet.address} has 0 Base Sepolia ETH. Grab free testnet ETH from https://www.alchemy.com/faucets/base-sepolia`
    );
  }

  console.log(`3/4 Deploying VulnStampRegistry(primus=${PRIMUS_BASE_SEPOLIA_VERIFIER})...`);
  const factory = new ethers.ContractFactory(abi, bytecode, wallet);
  const contract = await factory.deploy(PRIMUS_BASE_SEPOLIA_VERIFIER);
  await contract.deployed();
  console.log(`   Deployed at: ${contract.address}`);
  console.log(`   BaseScan:    https://sepolia.basescan.org/address/${contract.address}`);

  // Anchor the latest live production proof automatically if --anchor is passed (default true)
  if (!process.argv.includes('--no-anchor')) {
    console.log('4/4 Fetching live production receipt from https://vulnstamp.vercel.app/api/stamps...');
    const res = await fetch('https://vulnstamp.vercel.app/api/stamps?limit=1');
    const { stamps } = await res.json();
    const st = stamps?.[0];
    if (st?.attestation) {
      const tuple = formatAttestationTuple(st.attestation);
      const tx = await contract.anchorVulnStamp(
        tuple,
        st.vulnId,
        Boolean(st.slaVerdict?.breached)
      );
      console.log(`   Anchor tx submitted: ${tx.hash}`);
      const receipt = await tx.wait();
      console.log(
        `   Anchored ${st.stampId} (${st.vulnId}) in block ${receipt.blockNumber}!\n` +
          `   Tx URL: https://sepolia.basescan.org/tx/${tx.hash}\n`
      );
    }
  }
}

main().catch((err) => {
  console.error('Deployment failed:', err.message || err);
  process.exit(1);
});
