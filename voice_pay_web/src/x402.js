import { ExactEvmScheme } from "@x402/evm/exact/client";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";

const BASE_SEPOLIA_CHAIN_ID = "0x14a34";
const BASE_SEPOLIA_NETWORK = "eip155:84532";

async function ensureBaseSepolia(provider) {
  let chainId = await provider.request({ method: "eth_chainId" });
  if (String(chainId).toLowerCase() !== BASE_SEPOLIA_CHAIN_ID) {
    try {
      await provider.request({
        method: "wallet_switchEthereumChain",
        params: [{ chainId: BASE_SEPOLIA_CHAIN_ID }],
      });
    } catch (error) {
      if (error?.code !== 4902) throw error;
      await provider.request({
        method: "wallet_addEthereumChain",
        params: [{
          chainId: BASE_SEPOLIA_CHAIN_ID,
          chainName: "Base Sepolia",
          nativeCurrency: { name: "Sepolia Ether", symbol: "ETH", decimals: 18 },
          rpcUrls: ["https://sepolia.base.org"],
          blockExplorerUrls: ["https://sepolia.basescan.org"],
        }],
      });
      await provider.request({
        method: "wallet_switchEthereumChain",
        params: [{ chainId: BASE_SEPOLIA_CHAIN_ID }],
      });
    }
    chainId = await provider.request({ method: "eth_chainId" });
  }
  if (String(chainId).toLowerCase() !== BASE_SEPOLIA_CHAIN_ID) {
    throw new Error("Switch the wallet to Base Sepolia to continue.");
  }
}

export async function pay({ url, accessSecret, body, maxAmount }) {
  const provider = window.ethereum;
  if (!provider || typeof provider.request !== "function") {
    throw new Error("No browser EVM wallet was detected. Enable a compatible wallet extension, such as Bitget Wallet or MetaMask.");
  }

  const accounts = await provider.request({ method: "eth_requestAccounts" });
  const address = Array.isArray(accounts) ? String(accounts[0] || "") : "";
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
    throw new Error("The connected wallet did not return a valid address.");
  }
  await ensureBaseSepolia(provider);

  const signer = {
    address,
    async signTypedData(typedData) {
      const signature = await provider.request({
        method: "eth_signTypedData_v4",
        params: [address, JSON.stringify(typedData)],
      });
      if (typeof signature !== "string" || !signature.startsWith("0x")) {
        throw new Error("The wallet did not return a valid typed-data signature.");
      }
      return signature;
    },
  };
  const client = new x402Client()
    .register(BASE_SEPOLIA_NETWORK, new ExactEvmScheme(signer))
    .setSpendControls({
      maxAmountPerPayment: maxAmount,
    });
  const paidFetch = wrapFetchWithPayment(window.fetch.bind(window), client);
  return paidFetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Order-Access": accessSecret,
    },
    body: JSON.stringify(body),
  });
}

window.SecureDMX402 = { pay };
