function decodeBase64Url(value) {
    const padded = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
    const binary = atob(padded);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function encodeBase64Url(value) {
    const bytes = new Uint8Array(value);
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function serializeCredential(credential) {
    const response = credential.response;
    const serializedResponse = {
        clientDataJSON: encodeBase64Url(response.clientDataJSON),
    };
    if (response.attestationObject) {
        serializedResponse.attestationObject = encodeBase64Url(response.attestationObject);
        serializedResponse.transports = response.getTransports ? response.getTransports() : [];
    } else {
        serializedResponse.authenticatorData = encodeBase64Url(response.authenticatorData);
        serializedResponse.signature = encodeBase64Url(response.signature);
        serializedResponse.userHandle = response.userHandle ? encodeBase64Url(response.userHandle) : null;
    }
    return {
        id: credential.id,
        rawId: encodeBase64Url(credential.rawId),
        type: credential.type,
        response: serializedResponse,
        clientExtensionResults: credential.getClientExtensionResults(),
    };
}

async function runPasskey(button) {
    const feedback = document.getElementById("mfa-feedback");
    const csrfInput = document.querySelector('input[name="csrf_token"]');
    if (!window.PublicKeyCredential || !navigator.credentials || !csrfInput) {
        throw new Error("Ta przeglądarka nie obsługuje passkeyów.");
    }
    const csrfToken = csrfInput.value;
    const formData = new URLSearchParams({ csrf_token: csrfToken });
    const passwordInput = document.getElementById("passkey-password");
    if (passwordInput) formData.set("password", passwordInput.value);
    const optionsResponse = await fetch(button.dataset.passkeyOptions, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: formData,
    });
    const options = await optionsResponse.json();
    if (!optionsResponse.ok) throw new Error(options.detail || "Nie udało się rozpocząć weryfikacji passkeya.");

    options.challenge = decodeBase64Url(options.challenge);
    if (options.user) options.user.id = decodeBase64Url(options.user.id);
    for (const key of ["allowCredentials", "excludeCredentials"]) {
        if (options[key]) options[key] = options[key].map((item) => ({ ...item, id: decodeBase64Url(item.id) }));
    }

    const credential = button.dataset.passkeyOptions.includes("/login/")
        ? await navigator.credentials.get({ publicKey: options })
        : await navigator.credentials.create({ publicKey: options });
    if (!credential) throw new Error("Operacja passkey została anulowana.");

    const payload = serializeCredential(credential);
    const passkeyName = document.getElementById("passkey-name");
    if (passkeyName) payload.name = passkeyName.value.trim();
    const result = await fetch(button.dataset.passkeyVerify, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        body: JSON.stringify(payload),
    });
    const body = result.headers.get("content-type")?.includes("application/json") ? await result.json() : {};
    if (!result.ok) throw new Error(body.detail || "Weryfikacja passkeya nie powiodła się.");
    if (body.redirect) {
        window.location.assign(body.redirect);
        return;
    }
    if (body.recovery_codes) {
        feedback.textContent = "Zapisz poniższe kody odzyskiwania. Zestaw będzie widoczny tylko teraz.";
        const list = document.createElement("pre");
        list.textContent = body.recovery_codes.join("\n");
        feedback.append(list);
        return;
    }
    window.location.assign("/account/security");
}

document.querySelectorAll("[data-passkey-options]").forEach((button) => {
    button.addEventListener("click", async () => {
        const feedback = document.getElementById("mfa-feedback");
        button.disabled = true;
        if (feedback) feedback.textContent = "Oczekiwanie na potwierdzenie passkeyem…";
        try {
            await runPasskey(button);
        } catch (error) {
            if (feedback) feedback.textContent = error.message;
        } finally {
            button.disabled = false;
        }
    });
});