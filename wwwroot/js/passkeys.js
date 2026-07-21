// Client-side WebAuthn ceremony helpers, matching the flow described in the blog post:
// the server hands out challenge options, navigator.credentials does the actual
// cryptographic work with the platform authenticator, and the signed result goes back
// to the server for verification. No secret ever crosses the network in either step.

async function createPasskey() {
  const response = await fetch('/account/passkey-options', {
    method: 'POST',
    credentials: 'include',
  });
  if (!response.ok) {
    throw new Error(`Could not fetch creation options (${response.status})`);
  }
  const optionsJson = await response.json();
  const options = PublicKeyCredential.parseCreationOptionsFromJSON(optionsJson);

  try {
    // Prompts Windows Hello / Touch ID / a security key - entirely browser-handled.
    return await navigator.credentials.create({ publicKey: options });
  } catch (err) {
    // NotAllowedError: user cancelled the OS/biometric prompt, or it timed out
    // InvalidStateError: an authenticator for this account already has a credential registered
    // SecurityError: origin doesn't match the configured ServerDomain / RP ID
    console.error('Passkey creation failed:', err.name, err.message);
    throw err;
  }
}

async function registerPasskey() {
  const credential = await createPasskey();
  const credentialJson = JSON.stringify(credential.toJSON());

  const response = await fetch('/account/passkey-register', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: credentialJson,
  });

  if (!response.ok) {
    throw new Error(`Server rejected the passkey (${await response.text()})`);
  }
}

async function signInWithPasskey(username, mediation = 'optional') {
  const query = username ? `?username=${encodeURIComponent(username)}` : '';
  const response = await fetch(`/account/passkey-request-options${query}`, {
    method: 'POST',
    credentials: 'include',
  });
  if (!response.ok) {
    throw new Error(`Could not fetch request options (${response.status})`);
  }
  const optionsJson = await response.json();
  const options = PublicKeyCredential.parseRequestOptionsFromJSON(optionsJson);

  let credential;
  try {
    // 'conditional' shows saved passkeys as autofill suggestions instead of popping
    // a dialog immediately - the caller controls this per the article's guidance.
    credential = await navigator.credentials.get({ publicKey: options, mediation });
  } catch (err) {
    // NotAllowedError: user dismissed the prompt, or the request timed out
    console.error('Passkey sign-in failed:', err.name, err.message);
    throw err;
  }

  const credentialJson = JSON.stringify(credential.toJSON());
  const signInResponse = await fetch('/account/passkey-signin', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: credentialJson,
  });

  if (!signInResponse.ok) {
    throw new Error(`Sign-in rejected (${signInResponse.status})`);
  }
}
