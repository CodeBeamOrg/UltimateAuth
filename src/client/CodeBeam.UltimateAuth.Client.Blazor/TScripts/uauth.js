window.uauth = window.uauth || {};

window.uauth.storage = {
    set: function (scope, key, value) {
        const storage = scope === "local"
            ? window.localStorage
            : window.sessionStorage;

        storage.setItem(key, value);
    },

    get: function (scope, key) {
        const storage = scope === "local"
            ? window.localStorage
            : window.sessionStorage;

        return storage.getItem(key);
    },

    remove: function (scope, key) {
        const storage = scope === "local"
            ? window.localStorage
            : window.sessionStorage;

        storage.removeItem(key);
    },

    exists: function (scope, key) {
        const storage = scope === "local"
            ? window.localStorage
            : window.sessionStorage;

        return storage.getItem(key) !== null;
    }
};

window.uauth.submitForm = async function (
    form,
    trustedOrigin = null) {

    if (!form)
        return;

    if (!window.uauth.deviceId) {
        throw new Error("UAuth deviceId is not initialized.");
    }

    const validatedUrl = window.uauth.validateAuthUrl(
        form.action,
        trustedOrigin
    );

    form.action = validatedUrl;

    let udid = form.querySelector(
        "input[name='__uauth_device']"
    );

    if (!udid) {
        udid = document.createElement("input");
        udid.type = "hidden";
        udid.name = "__uauth_device";
        form.appendChild(udid);
    }

    udid.value = window.uauth.deviceId;

    await window.uauth.antiforgery.appendToForm(
        form,
        trustedOrigin
    );

    form.submit();
};

window.uauth.tryAndCommit = async function (options) {
    const {
        tryUrl,
        commitUrl,
        data,
        applicationProfile,
        trustedOrigin
    } = options;

    const validatedTryUrl = window.uauth.validateAuthUrl(
        tryUrl,
        trustedOrigin
    );

    const validatedCommitUrl = window.uauth.validateAuthUrl(
        commitUrl,
        trustedOrigin
    );

    const deviceId = window.uauth.deviceId;

    if (!deviceId) {
        throw new Error("UAuth deviceId is not initialized.");
    }

    const tryResponse = await window.uauth.postJson({
        url: validatedTryUrl,
        payload: data,
        applicationProfile,
        trustedOrigin
    });

    if (!tryResponse || !Number.isInteger(tryResponse.status)) {
        throw new Error("Invalid UAuth transport response.");
    }

    const status = tryResponse.status;
    if (status === 429) {
        return { isSuccess: false, status: 429, errorCode: "rate_limited", retryAfter: tryResponse.retryAfter ?? null };
    }
    const isHttpSuccess = status >= 200 && status < 300;
    const isClientError = status >= 400 && status < 500;

    if (!isHttpSuccess && !isClientError) {
        throw new Error(`Unexpected UAuth try response: HTTP ${status}.`);
    }

    const result = tryResponse.body;

    if (!result ||
        typeof result !== "object" ||
        Array.isArray(result) ||
        typeof result.isSuccess !== "boolean") {
        throw new Error("Invalid UAuth try response body.");
    }

    if (isClientError && result.isSuccess) {
        throw new Error("Successful authentication result returned with HTTP error.");
    }

    const normalized = {
        isSuccess: result.isSuccess,
        reason: result.reason ?? null,
        remainingAttempts: result.remainingAttempts ?? null,
        lockoutUntilUtc: result.lockoutUntilUtc ?? null,
        requiresMfa: result.requiresMfa ?? false,
        retryWithNewPkce: result.retryWithNewPkce ?? false,
        previewReceipt: result.previewReceipt ?? null
    };

    if (normalized.isSuccess) {
        const form = document.createElement("form");
        form.method = "POST";
        form.action = validatedCommitUrl;

        for (const key of Object.keys(data)) {
            const input = document.createElement("input");
            input.type = "hidden";
            input.name = key;
            input.value = data[key] ?? "";
            form.appendChild(input);
        }

        if (normalized.previewReceipt) {
            const receipt = document.createElement("input");
            receipt.type = "hidden";
            receipt.name = "PreviewReceipt";
            receipt.value = normalized.previewReceipt;
            form.appendChild(receipt);
        }

        const cp = document.createElement("input");
        cp.type = "hidden";
        cp.name = "__uauth_application_profile";
        cp.value = applicationProfile ?? "";
        form.appendChild(cp);

        const udid = document.createElement("input");
        udid.type = "hidden";
        udid.name = "__uauth_device";
        udid.value = deviceId;
        form.appendChild(udid);

        document.body.appendChild(form);
        try {
            await window.uauth.submitForm(form, trustedOrigin);
        }
        catch (error) {
            form.remove();
            throw error;
        }
    }

    return normalized;
};

window.uauth.post = async function (options) {
    const {
        url,
        mode,
        data,
        applicationProfile,
        trustedOrigin,
        accessToken = null
    } = options;

    const validatedUrl = window.uauth.validateAuthUrl(
        url,
        trustedOrigin
    );

    if (mode === "navigate") {
        const form = document.createElement("form");
        form.method = "POST";
        form.action = validatedUrl;

        const cp = document.createElement("input");
        cp.type = "hidden";
        cp.name = "__uauth_application_profile";
        cp.value = applicationProfile ?? "";
        form.appendChild(cp);

        const udid = document.createElement("input");
        udid.type = "hidden";
        udid.name = "__uauth_device";
        udid.value = window.uauth.deviceId;
        form.appendChild(udid);

        if (data) {
            for (const key in data) {
                const input = document.createElement("input");
                input.type = "hidden";
                input.name = key;
                input.value = data[key];
                form.appendChild(input);
            }
        }

        document.body.appendChild(form);
        try {
            await window.uauth.submitForm(form, trustedOrigin);
        }
        catch (error) {
            form.remove();
            throw error;
        }
        return null;
    }

    const isLogout =
        mode === "logout" ||
        mode === "logout-observe";
  
    return window.uauth.request({
        url: validatedUrl,
        method: "POST",
        payload: data,
        applicationProfile,
        contentType: "form",
        credentials: "include",
        allowCrossOriginCredentials: true,
        antiforgery: true,
        trustedOrigin,
        accessToken,
        navigateOnSuccess: mode === "logout",
        headers: isLogout
            ? { "X-UAuth-Logout-Mode": "observe" }
            : {}
    });
};

window.uauth.postJson = function (options) {
    const url = window.uauth.validateAuthUrl(
        options.url,
        options.trustedOrigin
    );

    return window.uauth.request({
        url,
        method: "POST",
        payload: options.payload,
        applicationProfile: options.applicationProfile,
        contentType: "json",
        accessToken: options.accessToken ?? null,
        credentials: "include",
        allowCrossOriginCredentials: true,
        antiforgery: true,
        trustedOrigin: options.trustedOrigin
    });
};

window.uauth.request = async function (options) {
    const {
        followRedirects = false,
        navigateOnSuccess = false,
        url,
        method = "GET",
        payload = null,
        applicationProfile = "",
        contentType = "json",
        credentials = "same-origin",
        accessToken = null,
        headers: customHeaders = {}
    } = options;

    if (!url) {
        throw new Error("Request URL is required.");
    }

    const requestUrl = new URL(url, document.baseURI);

    if (!["http:", "https:"].includes(requestUrl.protocol)) {
        throw new Error("Unsupported request URL protocol.");
    }

    const requestMethod = method.toUpperCase();

    if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(requestMethod)) {
        throw new Error(`Unsupported HTTP method: ${requestMethod}`);
    }

    if (!["same-origin", "include", "omit"].includes(credentials)) {
        throw new Error("Invalid credentials policy.");
    }

    if (credentials === "include" &&
        requestUrl.origin !== window.location.origin &&
        !options.allowCrossOriginCredentials) {
        throw new Error("Cross-origin credentials require explicit authorization.");
    }

    if (!window.uauth.deviceId) {
        throw new Error("UAuth deviceId is not initialized.");
    }

    const headers = {
        ...customHeaders,
        "X-UDID": window.uauth.deviceId,
        "X-UAuth-ApplicationProfile": applicationProfile,
        "X-Requested-With": "UAuth"
    };

    if (accessToken !== null) {
        if (typeof accessToken !== "string" ||
            accessToken.length === 0 ||
            /[\r\n]/.test(accessToken)) {
            throw new Error("Invalid authentication access token.");
        }

        if (requestUrl.protocol !== "https:" &&
            !["localhost", "127.0.0.1", "[::1]"].includes(requestUrl.hostname)) {
            throw new Error("Bearer access token requests require HTTPS.");
        }

        // Only send the credential to the validated authentication origin.
        const trustedUrl = window.uauth.validateAuthUrl(
            requestUrl.href,
            options.trustedOrigin
        );

        if (new URL(trustedUrl).origin !== requestUrl.origin) {
            throw new Error("Invalid authentication token destination.");
        }

        headers["Authorization"] = `Bearer ${accessToken}`;
    }

    let body = null;

    if (payload !== null && payload !== undefined) {
        if (requestMethod === "GET") {
            throw new Error("GET requests cannot contain a body.");
        }

        if (contentType === "json") {
            headers["Content-Type"] = "application/json";
            body = JSON.stringify(payload);
        }
        else if (contentType === "form") {
            headers["Content-Type"] = "application/x-www-form-urlencoded";

            body = new URLSearchParams();

            for (const [key, value] of Object.entries(payload)) {
                body.append(key, value ?? "");
            }
        }
        else {
            throw new Error("Unsupported content type.");
        }
    }

    if (requestMethod !== "GET" && options.antiforgery === true) {
        const tokenUrl = window.uauth.validateAuthUrl(
            window.uauth.antiforgery.tokenUrl,
            options.trustedOrigin
        );

        if (new URL(tokenUrl).origin !== requestUrl.origin) {
            throw new Error("UAuth antiforgery token origin differs from request origin.");
        }

        const token = await window.uauth.antiforgery.getToken(options.trustedOrigin, accessToken, applicationProfile);
        headers[token.headerName] = token.requestToken;
    }

    let response;

    try {
        response = await fetch(requestUrl.href, {
            method: requestMethod,
            credentials,
            redirect: followRedirects ? "follow" : "error",
            headers,
            body
        });
    }
    catch (error) {
        if (error instanceof TypeError) {
            return {
                ok: false,
                status: 0,
                refreshOutcome: null,
                body: null
            };
        }

        throw error;
    }

    let responseBody = null;

    if (response.status !== 204 && response.status !== 205) {
        const text = await response.text();

        if (text) {
            try {
                responseBody = JSON.parse(text);
            }
            catch {
                responseBody = text;
            }
        }
    }

    // Only the observed logout transport follows a successful server redirect.
    // A rejected POST never navigates, clears storage, or causes a second POST.
    if (navigateOnSuccess && response.ok) {
        const redirectUrl = responseBody?.redirectUrl;

        if (typeof redirectUrl === "string" && redirectUrl.length > 0) {
            const target = new URL(redirectUrl, window.location.origin);

            if (!["http:", "https:"].includes(target.protocol)) {
                throw new Error("Invalid logout redirect protocol.");
            }

            window.location.assign(target.href);
        }
    }

    const accessTokenHeader = response.headers.get("X-UAuth-Access-Header");

    let responseAccessToken = null;
    let accessTokenExpiresAt = null;
    let accessTokenFormat = null;
    let accessTokenHeaderFormat = null;

    if (response.ok && accessTokenHeader) {
        if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(accessTokenHeader)) {
            throw new Error("Invalid access token header name.");
        }

        responseAccessToken = response.headers.get(accessTokenHeader);
        accessTokenExpiresAt = response.headers.get("X-UAuth-Access-Expires");
        accessTokenFormat = response.headers.get("X-UAuth-Access-Format");
        accessTokenHeaderFormat = response.headers.get("X-UAuth-Access-HeaderFormat");
    }

    return {
        retryAfter: response.headers.get("Retry-After"),
        ok: response.ok,
        status: response.status,
        refreshOutcome: response.headers.get("X-UAuth-Refresh"),
        authRecovery: response.headers.get("X-UAuth-Auth-Recovery"),
        accessToken: responseAccessToken,
        accessTokenExpiresAt,
        accessTokenFormat,
        accessTokenHeaderFormat,
        body: responseBody
    };
};

window.uauth.resourceRequest = async function (options) {
    const {
        url,
        baseAddress,
        method = "GET",
        payload = null,
        applicationProfile = "",
        credentials = "Auto",
        accessToken = null,
        requestId
    } = options;

    if (!url || typeof url !== "string") {
        throw new Error("Resource request URL is required.");
    }

    const baseUrl = baseAddress
        ? new URL(baseAddress)
        : new URL(window.location.origin + "/");

    if (!["http:", "https:"].includes(baseUrl.protocol)) {
        throw new Error("Invalid Resource API protocol.");
    }

    if (baseUrl.username || baseUrl.password ||
        baseUrl.search || baseUrl.hash) {
        throw new Error("Invalid Resource API base address.");
    }

    const requestUrl = new URL(url, baseUrl);

    if (requestUrl.origin !== baseUrl.origin) {
        throw new Error("Resource request target differs from configured API origin.");
    }

    if (requestUrl.username || requestUrl.password) {
        throw new Error("Resource URL cannot contain credentials.");
    }

    if (!["http:", "https:"].includes(requestUrl.protocol)) {
        throw new Error("Unsupported Resource API protocol.");
    }

    const requestMethod = method.toUpperCase();

    if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(requestMethod)) {
        throw new Error("Unsupported Resource API method.");
    }

    if ((requestMethod === "GET") && payload !== null) {
        throw new Error("GET requests cannot contain a body.");
    }

    let resolvedCredentials;

    switch (credentials.toLowerCase()) {
        case "auto":
            resolvedCredentials =
                requestUrl.origin === window.location.origin
                    ? "same-origin"
                    : "include";
            break;

        case "sameorigin":
            resolvedCredentials = "same-origin";
            break;

        case "include":
            resolvedCredentials = "include";
            break;

        case "omit":
            resolvedCredentials = "omit";
            break;

        default:
            throw new Error("Invalid Resource credentials mode.");
    }

    if (resolvedCredentials === "include" &&
        requestUrl.protocol !== "https:" &&
        !["localhost", "127.0.0.1", "[::1]"].includes(requestUrl.hostname)) {
        throw new Error(
            "Cross-origin credential requests require HTTPS.");
    }

    if (!window.uauth.deviceId) {
        throw new Error("UAuth deviceId is not initialized.");
    }

    const headers = {
        "X-UDID": window.uauth.deviceId,
        "X-UAuth-ApplicationProfile": applicationProfile,
        "X-Requested-With": "UAuth"
    };

    if (accessToken !== null) {
        if (typeof accessToken !== "string" ||
            accessToken.length === 0 ||
            /[\r\n]/.test(accessToken)) {
            throw new Error("Invalid Resource API access token.");
        }

        if (requestUrl.protocol !== "https:" &&
            !["localhost", "127.0.0.1", "[::1]"].includes(requestUrl.hostname)) {
            throw new Error("Bearer access token requests require HTTPS.");
        }

        headers["Authorization"] = `Bearer ${accessToken}`;
    }

    let body = null;

    if (payload !== null && payload !== undefined) {
        headers["Content-Type"] = "application/json";
        body = JSON.stringify(payload);
    }

    let response;

    const controller = new AbortController();

    if (requestId) {
        if (window.uauth.resourceRequests.has(requestId)) {
            throw new Error("Duplicate Resource request ID.");
        }

        window.uauth.resourceRequests.set(requestId, controller);
    }

    try {
        const response = await fetch(requestUrl.href, {
            method: requestMethod,
            credentials: resolvedCredentials,
            redirect: "error",
            headers,
            body,
            signal: controller.signal
        });

        let responseBody = null;

        if (response.status !== 204 && response.status !== 205) {
            const text = await response.text();

            if (text.length > 0) {
                responseBody = text;
            }
        }

        return {
            retryAfter: response.headers.get("Retry-After"),
            authRecovery: response.headers.get("X-UAuth-Auth-Recovery"),
            ok: response.ok,
            status: response.status,
            body: responseBody,
            contentType: response.headers.get("Content-Type")
        };
    }
    catch (error) {
        if (error?.name === "AbortError") {
            throw error;
        }

        if (error instanceof TypeError) {
            return {
                ok: false,
                status: 0,
                body: null,
                contentType: null
            };
        }

        throw error;
    }
    finally {
        if (requestId) {
            window.uauth.resourceRequests.delete(requestId);
        }
    }
};

window.uauth.resourceRequests = new Map();

window.uauth.cancelResourceRequest = function (requestId) {
    const controller = window.uauth.resourceRequests.get(requestId);

    if (!controller) {
        return false;
    }

    controller.abort();
    return true;
};

window.uauth.validateAuthUrl = function (url, trustedOrigin = null) {
    if (!url || typeof url !== "string") {
        throw new Error("Authentication URL is required.");
    }

    const origin = trustedOrigin
        ? new URL(trustedOrigin, window.location.origin)
        : new URL(window.location.origin);

    const target = new URL(url, document.baseURI);

    if (!["http:", "https:"].includes(origin.protocol)) {
        throw new Error("Unsupported trusted origin protocol.");
    }

    if (!["http:", "https:"].includes(target.protocol)) {
        throw new Error("Unsupported authentication URL protocol.");
    }

    if (origin.username || origin.password) {
        throw new Error("Trusted origin cannot contain credentials.");
    }

    if (target.username || target.password) {
        throw new Error("Authentication URL cannot contain credentials.");
    }

    if (target.origin !== origin.origin) {
        throw new Error("Authentication request target differs from the trusted UAuthHub origin.");
    }

    return target.href;
};

window.uauth.commitLoginForm = async function (
    form,
    commitUrl,
    applicationProfile,
    trustedOrigin
) {
    const fields = new FormData(form);
    const payload = Object.create(null);

    for (const [key, value] of fields.entries()) {
        if (typeof value !== "string") {
            throw new Error("File values are not supported in login forms.");
        }

        if (Object.hasOwn(payload, key)) {
            throw new Error(`Duplicate login form field: ${key}.`);
        }

        payload[key] = value;
    }

    if (Object.hasOwn(payload, "__uauth_response_mode")) {
        throw new Error("Reserved UAuth form field.");
    }

    payload.__uauth_response_mode = "fetch";

    return window.uauth.post({
        url: commitUrl,
        mode: "fetch",
        data: payload,
        applicationProfile,
        trustedOrigin
    });
};

window.uauth.getLoginTransport = function (options) {
    const url = window.uauth.validateAuthUrl(
        options.url,
        options.trustedOrigin
    );

    return window.uauth.request({
        url,
        method: "GET",
        applicationProfile: options.applicationProfile,
        credentials: "include",
        allowCrossOriginCredentials: true,
        antiforgery: false,
        trustedOrigin: options.trustedOrigin
    });
};

window.uauth.antiforgery = {
    tokenUrl: null,

    configure: function (options) {
        if (!options?.tokenUrl) {
            throw new Error("UAuth antiforgery token URL is required.");
        }

        this.tokenUrl = window.uauth.validateAuthUrl(
            options.tokenUrl,
            options.trustedOrigin
        );
    },

    getToken: async function (trustedOrigin, accessToken = null, applicationProfile = "") {
        if (!this.tokenUrl) {
            throw new Error("UAuth antiforgery is not configured.");
        }

        const url = window.uauth.validateAuthUrl(
            this.tokenUrl,
            trustedOrigin
        );

        const headers = {
            "X-UDID": window.uauth.deviceId,
            "X-UAuth-ApplicationProfile": applicationProfile
        };

        if (accessToken !== null) {
            if (typeof accessToken !== "string" ||
                accessToken.length === 0 ||
                /[\r\n]/.test(accessToken)) {
                throw new Error("Invalid UAuth access token.");
            }

            const target = new URL(url);

            if (target.protocol !== "https:" &&
                !["localhost", "127.0.0.1", "[::1]"].includes(target.hostname)) {
                throw new Error("Bearer access token requests require HTTPS.");
            }

            headers["Authorization"] = `Bearer ${accessToken}`;
        }

        const response = await fetch(url, {
            method: "GET",
            credentials: "include",
            cache: "no-store",
            redirect: "error",
            headers
        });

        if (!response.ok) {
            throw new Error(
                `Unable to obtain UAuth antiforgery token: HTTP ${response.status}.`
            );
        }

        const token = await response.json();

        if (!token?.requestToken ||
            !token?.headerName ||
            !token?.formFieldName) {
            throw new Error("Invalid UAuth antiforgery response.");
        }

        return token;
    },

    appendToForm: async function (form, trustedOrigin) {
        const token = await this.getToken(trustedOrigin);

        let input = Array.from(form.elements)
            .find(element => element.name === token.formFieldName);

        if (!input) {
            input = document.createElement("input");
            input.type = "hidden";
            input.name = token.formFieldName;
            form.appendChild(input);
        }

        input.value = token.requestToken;
    }
};

window.uauth.submitLoginForm = async function (form, options) {
    if (!(form instanceof HTMLFormElement)) {
        throw new Error("A native HTML form is required.");
    }

    const {
        mode,
        tryUrl,
        commitUrl,
        applicationProfile,
        trustedOrigin,
        isPkce,
        transport = "Auto",
        transportUrl,
        returnUrl
    } = options;

    if (!["TryOnly", "TryAndCommit", "DirectCommit"].includes(mode)) {
        throw new Error("Unsupported UAuth submit mode.");
    }

    if (!window.uauth.deviceId) {
        throw new Error("UAuth deviceId is not initialized.");
    }

    const validatedCommitUrl = window.uauth.validateAuthUrl(
        commitUrl,
        trustedOrigin
    );

    const validatedTryUrl = mode === "DirectCommit"
        ? null
        : window.uauth.validateAuthUrl(tryUrl, trustedOrigin);

    // Read credentials from the original browser inputs.
    // Never return them to Blazor or copy them to hidden inputs.
    const fields = new FormData(form);

    const identifiers = fields.getAll("Identifier");
    const secrets = fields.getAll("Secret");

    if (identifiers.length !== 1 || secrets.length !== 1) {
        throw new Error(
            "Login form requires exactly one Identifier and one Secret."
        );
    }

    const identifier = identifiers[0];
    const secret = secrets[0];

    if (typeof identifier !== "string" ||
        typeof secret !== "string" ||
        !identifier.trim() ||
        !secret.trim()) {
        throw new Error("Identifier and Secret are required.");
    }

    if (isPkce) {
        for (const name of ["authorization_code", "code_verifier"]) {
            const values = fields.getAll(name);

            if (values.length !== 1 ||
                typeof values[0] !== "string" ||
                !values[0]) {
                throw new Error(`Missing or duplicate PKCE field: ${name}`);
            }
        }
    }

    // Commit always uses the original form.
    // No second form and no hidden password copy.
    if (isPkce) {
        const hubId = fields.get("hub_session_id");

        if (typeof hubId !== "string" || !hubId) {
            throw new Error("Missing PKCE Hub session ID.");
        }

        const target = new URL(validatedCommitUrl);
        target.searchParams.set("uauth_hub", hubId);

        form.action = target.href;
    } else {
        form.action = validatedCommitUrl;
    }

    const commit = async () => {
        if (!["Auto", "Fetch", "Navigation"].includes(transport)) {
            throw new Error("Unsupported login transport.");
        }

        const capabilitiesResponse = await window.uauth.getLoginTransport({
            url: transportUrl,
            applicationProfile,
            trustedOrigin
        });

        if (!capabilitiesResponse?.ok ||
            !capabilitiesResponse.body?.supported) {
            throw new Error("Login transport is unavailable or unsupported.");
        }

        const info = capabilitiesResponse.body;

        const selected = transport === "Auto"
            ? info.navigationSupported && Boolean(returnUrl)
                ? "Navigation"
                : "Fetch"
            : transport;

        if (selected === "Navigation") {
            if (!info.navigationSupported) {
                throw new Error(
                    "Navigation is incompatible with header-based credential delivery."
                );
            }

            await window.uauth.submitForm(form, trustedOrigin);
            return null;
        }

        const response = await window.uauth.commitLoginForm(
            form,
            form.action,
            applicationProfile,
            trustedOrigin
        );

        if (!response?.ok) {
            throw new Error(
                `Login commit failed: HTTP ${response?.status ?? 0}.`
            );
        }

        return {
            commit: response,
            accessTokenInHeader: info.accessTokenInHeader
        };
    };

    if (mode === "DirectCommit") {
        return await commit();
    }

    const payload = {
        Identifier: identifier,
        Secret: secret
    };

    if (isPkce) {
        payload.authorization_code = fields.get("authorization_code");
        payload.code_verifier = fields.get("code_verifier");
        payload.__uauth_return_url = fields.get("__uauth_return_url") ?? "";
        payload.hub_session_id = fields.get("hub_session_id") ?? "";
    } else {
        payload.ReturnUrl = fields.get("__uauth_return_url") ?? "";
    }

    const response = await window.uauth.postJson({
        url: validatedTryUrl,
        payload,
        applicationProfile,
        trustedOrigin
    });

    if (!response || !Number.isInteger(response.status)) {
        throw new Error("Invalid UAuth transport response.");
    }

    if (response.status === 429) {
        return {
            isSuccess: false,
            status: 429,
            errorCode: "rate_limited",
            retryAfter: response.retryAfter ?? null
        };
    }

    const isHttpSuccess =
        response.status >= 200 && response.status < 300;

    const isClientError =
        response.status >= 400 && response.status < 500;

    if (!isHttpSuccess && !isClientError) {
        throw new Error(
            `Unexpected UAuth try response: HTTP ${response.status}.`
        );
    }

    const result = response.body;

    if (!result ||
        typeof result !== "object" ||
        Array.isArray(result) ||
        typeof result.isSuccess !== "boolean") {
        throw new Error("Invalid UAuth try response body.");
    }

    if (isClientError && result.isSuccess) {
        throw new Error(
            "Successful authentication result returned with HTTP error."
        );
    }

    if (mode === "TryAndCommit" && result.isSuccess) {
        if (result.previewReceipt) {
            let receipt = Array.from(form.elements)
                .find(element => element.name === "PreviewReceipt");

            if (!receipt) {
                receipt = document.createElement("input");
                receipt.type = "hidden";
                receipt.name = "PreviewReceipt";
                form.appendChild(receipt);
            }

            receipt.value = result.previewReceipt;
        }

        const completion = await commit();

        if (completion) {
            return {
                ...result,
                ...completion
            };
        }
    }

    // Only the non-credential authentication result crosses JS interop.
    return result;
};

window.uauth.setDeviceId = function (value) {
    window.uauth.deviceId = value;
};

window.uauth.getDeviceInfo = function () {
    return {
        userAgent: navigator.userAgent,
        platform: navigator.platform,
        language: navigator.language
    };
};
