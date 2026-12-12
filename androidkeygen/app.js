const aliasInput = document.querySelector("#alias");
const generateButton = document.querySelector("#generate");
const downloadButton = document.querySelector("#download");
const clearButton = document.querySelector("#clear");
const resultSection = document.querySelector("#results");
const secretFields = document.querySelector("#secret-fields");
const statusMessage = document.querySelector("#status");

const passwordAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
let keystoreBlob = null;
let keystoreAlias = null;

function setStatus(message) {
  statusMessage.textContent = message;
}

function randomPassword(length) {
  const maxByte = Math.floor(256 / passwordAlphabet.length) * passwordAlphabet.length;
  let password = "";

  while (password.length < length) {
    const bytes = new Uint8Array(length - password.length + 8);
    window.crypto.getRandomValues(bytes);
    for (const byte of bytes) {
      if (byte < maxByte) {
        password += passwordAlphabet[byte % passwordAlphabet.length];
        if (password.length === length) break;
      }
    }
  }

  return password;
}

function createKeyPair() {
  return new Promise((resolve, reject) => {
    const state = forge.pki.rsa.createKeyPairGenerationState(2048, 0x10001);
    const step = () => {
      try {
        if (forge.pki.rsa.stepKeyPairGenerationState(state, 100)) {
          resolve(state.keys);
        } else {
          window.setTimeout(step, 1);
        }
      } catch (error) {
        reject(error);
      }
    };
    step();
  });
}

function createKeystore(keys, alias, password) {
  const certificate = forge.pki.createCertificate();
  certificate.publicKey = keys.publicKey;

  const serialBytes = new Uint8Array(16);
  window.crypto.getRandomValues(serialBytes);
  serialBytes[0] &= 0x7f;
  if (serialBytes.every((byte) => byte === 0)) serialBytes[15] = 1;
  certificate.serialNumber = Array.from(serialBytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

  certificate.validity.notBefore = new Date();
  certificate.validity.notAfter = new Date(Date.now() + 100 * 365 * 24 * 60 * 60 * 1000);
  const subject = [{ name: "commonName", value: "BreezeCall Android Signing" }];
  certificate.setSubject(subject);
  certificate.setIssuer(subject);
  certificate.setExtensions([
    { name: "basicConstraints", cA: false },
    { name: "keyUsage", digitalSignature: true }
  ]);
  certificate.sign(keys.privateKey, forge.md.sha256.create());

  const p12 = forge.pkcs12.toPkcs12Asn1(keys.privateKey, [certificate], password, {
    algorithm: "aes256",
    count: 10000,
    friendlyName: alias
  });
  const der = forge.asn1.toDer(p12).getBytes();
  const bytes = Uint8Array.from(der, (character) => character.charCodeAt(0));

  return new Blob([bytes], { type: "application/x-pkcs12" });
}

function addSecretField(name, value) {
  const wrapper = document.createElement("div");
  wrapper.className = "secret";

  const heading = document.createElement("div");
  heading.className = "secret-heading";
  const label = document.createElement("label");
  const id = `secret-${name.toLowerCase()}`;
  label.htmlFor = id;
  label.textContent = name;
  const copyButton = document.createElement("button");
  copyButton.type = "button";
  copyButton.className = "secondary";
  copyButton.textContent = "Copy";

  const textarea = document.createElement("textarea");
  textarea.id = id;
  textarea.readOnly = true;
  textarea.value = value;
  textarea.setAttribute("aria-label", name);

  copyButton.addEventListener("click", async () => {
    textarea.focus();
    textarea.select();
    try {
      await navigator.clipboard.writeText(value);
      setStatus(`${name} copied to the clipboard.`);
    } catch {
      const copied = document.execCommand("copy");
      setStatus(copied ? `${name} copied to the clipboard.` : `Select the value for ${name} and copy it manually.`);
    }
  });

  heading.append(label, copyButton);
  wrapper.append(heading, textarea);
  secretFields.append(wrapper);
}

function downloadKeystore() {
  if (!keystoreBlob) return;
  const url = URL.createObjectURL(keystoreBlob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${keystoreAlias}-android-signing.p12`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  setStatus("Keystore backup downloaded. Store it somewhere safe.");
}

generateButton.addEventListener("click", async () => {
  const alias = aliasInput.value.trim();
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(alias)) {
    setStatus("Alias must contain 1–64 letters, numbers, underscores, or hyphens.");
    aliasInput.focus();
    return;
  }
  if (!window.crypto?.getRandomValues) {
    setStatus("Secure browser randomness is unavailable. Use a current browser and reopen this page.");
    return;
  }

  generateButton.disabled = true;
  aliasInput.disabled = true;
  setStatus("Generating a 2048-bit RSA key in this browser. This can take a little while; keep the page open.");

  try {
    const password = randomPassword(32);
    const keys = await createKeyPair();
    keystoreBlob = createKeystore(keys, alias, password);
    keystoreAlias = alias;

    addSecretField("ANDROID_KEYSTORE_BASE64", await blobToBase64(keystoreBlob));
    addSecretField("ANDROID_KEYSTORE_PASSWORD", password);
    addSecretField("ANDROID_KEY_ALIAS", alias);
    addSecretField("ANDROID_KEY_PASSWORD", password);
    resultSection.hidden = false;
    setStatus("Key generated. Download the backup and save all four values as repository Actions secrets.");
  } catch (error) {
    keystoreBlob = null;
    keystoreAlias = null;
    generateButton.disabled = false;
    aliasInput.disabled = false;
    setStatus(`Key generation failed: ${error instanceof Error ? error.message : String(error)}. Try again in a current browser.`);
  }
});

function blobToBase64(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = reader.result;
      if (typeof dataUrl !== "string") {
        reject(new Error("Could not encode the keystore."));
        return;
      }
      resolve(dataUrl.slice(dataUrl.indexOf(",") + 1));
    };
    reader.onerror = () => reject(reader.error || new Error("Could not read the generated keystore."));
    reader.readAsDataURL(blob);
  });
}

downloadButton.addEventListener("click", downloadKeystore);

clearButton.addEventListener("click", () => {
  if (!window.confirm("Clear the generated key values from this page? Make sure you have safely saved the keystore backup and all secrets first.")) return;
  keystoreBlob = null;
  keystoreAlias = null;
  secretFields.replaceChildren();
  resultSection.hidden = true;
  aliasInput.disabled = false;
  generateButton.disabled = false;
  setStatus("Generated values cleared. Generating a new key creates a different signing identity.");
});
