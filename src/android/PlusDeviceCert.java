package com.plus.devicecert;

import android.app.Activity;
import android.content.Context;
import android.security.KeyChain;
import android.security.KeyChainAliasCallback;
import android.security.KeyChainException;
import android.util.Base64;

import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaPlugin;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;

/**
 * Ondertekent een server-challenge (nonce) met de private key van een certificaat
 * dat door de MDM (Workspace ONE) in de Android KeyChain is geïnstalleerd.
 *
 * Acties:
 *  - signChallenge(alias, nonceBase64, autoRequestAccess)
 *      -> { signature, certificate, algorithm, alias }
 *  - requestAccess(alias)
 *      -> { alias }
 *  - getStatus(alias)
 *      -> { accessible, alias, subject?, issuer?, notAfter?, error? }
 *
 * Fouten worden altijd teruggegeven als { code, message }.
 *
 * Android-versies: Android 10+ geeft bij KeyChain.getPrivateKey null terug als de app
 * nog geen toegang heeft; Android 9 en lager gooien dan een KeyChainException
 * ("uid ... doesn't have permission to access the requested alias"). Beide gevallen
 * worden hier als "nog geen toegang" behandeld, zodat de toegangsvraag ook op 8.x verschijnt.
 */
public class PlusDeviceCert extends CordovaPlugin {

    private static final int MAX_NONCE_BYTES = 1024;
    private static final String[] KEY_TYPES = new String[]{"RSA", "EC"};

    /**
     * Vaste tekst die vóór de nonce-bytes wordt gezet voordat er ondertekend wordt.
     * Moet EXACT gelijk zijn aan ContextPrefix in de extensie DeviceCertVerify
     * (DeviceCertVerifier.cs). Zo kan de sleutel alleen challenges ondertekenen.
     */
    static final String CONTEXT_PREFIX = "DEVICECERT-CHALLENGE-V1:";

    // Foutcodes (ook gedocumenteerd in README.md)
    static final String INVALID_INPUT = "INVALID_INPUT";
    static final String KEY_NOT_ACCESSIBLE = "KEY_NOT_ACCESSIBLE";
    static final String ACCESS_DENIED = "ACCESS_DENIED";
    static final String WRONG_ALIAS = "WRONG_ALIAS";
    static final String CERT_NOT_FOUND = "CERT_NOT_FOUND";
    static final String UNSUPPORTED_KEY = "UNSUPPORTED_KEY";
    static final String KEYCHAIN_ERROR = "KEYCHAIN_ERROR";
    static final String SIGN_FAILED = "SIGN_FAILED";

    private interface AccessResult {
        void granted(String alias);
        void denied();
    }

    @Override
    public boolean execute(String action, final JSONArray args, final CallbackContext cb) throws JSONException {
        final String alias = stringArg(args, 0);

        if ("signChallenge".equals(action)) {
            final String nonce = stringArg(args, 1);
            final boolean autoRequest = args.length() < 3 || args.isNull(2) || args.optBoolean(2, true);
            cordova.getThreadPool().execute(new Runnable() {
                @Override
                public void run() {
                    signChallenge(alias, nonce, autoRequest, cb);
                }
            });
            return true;
        }

        if ("requestAccess".equals(action)) {
            if (alias.isEmpty()) {
                fail(cb, INVALID_INPUT, "Alias ontbreekt.");
                return true;
            }
            requestAccess(alias, new AccessResult() {
                @Override
                public void granted(String chosen) {
                    JSONObject r = new JSONObject();
                    try {
                        r.put("alias", chosen);
                    } catch (JSONException ignored) {
                    }
                    cb.success(r);
                }

                @Override
                public void denied() {
                    fail(cb, ACCESS_DENIED, "Toegang tot het certificaat is geweigerd of er is geen certificaat gekozen.");
                }
            });
            return true;
        }

        if ("getStatus".equals(action)) {
            cordova.getThreadPool().execute(new Runnable() {
                @Override
                public void run() {
                    getStatus(alias, cb);
                }
            });
            return true;
        }

        return false;
    }

    // ---------------------------------------------------------------------------------------------

    private void signChallenge(final String alias, final String nonceB64, boolean autoRequest, final CallbackContext cb) {
        if (alias.isEmpty()) {
            fail(cb, INVALID_INPUT, "Alias ontbreekt.");
            return;
        }

        byte[] nonce;
        try {
            nonce = Base64.decode(nonceB64, Base64.DEFAULT);
        } catch (IllegalArgumentException e) {
            fail(cb, INVALID_INPUT, "Nonce is geen geldige Base64.");
            return;
        }
        if (nonce.length == 0 || nonce.length > MAX_NONCE_BYTES) {
            fail(cb, INVALID_INPUT, "Nonce moet tussen 1 en " + MAX_NONCE_BYTES + " bytes zijn.");
            return;
        }

        Context ctx = cordova.getActivity().getApplicationContext();
        PrivateKey key = null;
        X509Certificate[] chain = null;
        String noAccessDetail = null;
        try {
            // Android 10+: null als de alias niet bestaat of deze app er (nog) geen toegang toe heeft.
            key = KeyChain.getPrivateKey(ctx, alias);
            chain = key == null ? null : KeyChain.getCertificateChain(ctx, alias);
        } catch (KeyChainException e) {
            // Android 9 en lager: geen toegang = exception in plaats van null.
            noAccessDetail = e.getMessage();
            key = null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            fail(cb, KEYCHAIN_ERROR, "Ophalen van het certificaat is onderbroken.");
            return;
        }

        if (key == null) {
            if (!autoRequest) {
                if (noAccessDetail != null) {
                    fail(cb, KEYCHAIN_ERROR, "Fout bij het ophalen van het certificaat: " + noAccessDetail);
                } else {
                    fail(cb, KEY_NOT_ACCESSIBLE,
                            "Certificaat '" + alias + "' bestaat niet op dit toestel of de app heeft er geen toegang toe.");
                }
                return;
            }
            // Eénmalig toegang vragen. Op een beheerd toestel kan de MDM dit stil beantwoorden.
            requestAccess(alias, new AccessResult() {
                @Override
                public void granted(String chosen) {
                    if (!alias.equals(chosen)) {
                        fail(cb, WRONG_ALIAS, "Er is een ander certificaat gekozen ('" + chosen + "') dan verwacht ('" + alias + "').");
                        return;
                    }
                    cordova.getThreadPool().execute(new Runnable() {
                        @Override
                        public void run() {
                            signChallenge(alias, nonceB64, false, cb);
                        }
                    });
                }

                @Override
                public void denied() {
                    fail(cb, ACCESS_DENIED, "Toegang tot het certificaat is geweigerd of er is geen certificaat gekozen.");
                }
            });
            return;
        }

        if (chain == null || chain.length == 0) {
            fail(cb, CERT_NOT_FOUND, "Geen certificaat gevonden bij alias '" + alias + "'.");
            return;
        }

        String algorithm = signatureAlgorithm(key);
        if (algorithm == null) {
            fail(cb, UNSUPPORTED_KEY, "Niet-ondersteund sleuteltype: " + key.getAlgorithm());
            return;
        }

        try {
            Signature s = Signature.getInstance(algorithm);
            s.initSign(key);
            s.update(buildMessage(nonce));
            byte[] signature = s.sign();

            JSONObject r = new JSONObject();
            r.put("signature", Base64.encodeToString(signature, Base64.NO_WRAP));
            r.put("certificate", Base64.encodeToString(chain[0].getEncoded(), Base64.NO_WRAP));
            r.put("algorithm", algorithm);
            r.put("alias", alias);
            cb.success(r);
        } catch (Exception e) {
            fail(cb, SIGN_FAILED, "Ondertekenen mislukt: " + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    private void getStatus(String alias, CallbackContext cb) {
        if (alias.isEmpty()) {
            fail(cb, INVALID_INPUT, "Alias ontbreekt.");
            return;
        }
        Context ctx = cordova.getActivity().getApplicationContext();
        JSONObject r = new JSONObject();
        try {
            r.put("alias", alias);
            PrivateKey key;
            try {
                key = KeyChain.getPrivateKey(ctx, alias);
            } catch (KeyChainException e) {
                // Android 9 en lager: geen toegang = exception.
                key = null;
                r.put("error", e.getMessage());
            }
            r.put("accessible", key != null);
            if (key != null) {
                X509Certificate[] chain = KeyChain.getCertificateChain(ctx, alias);
                if (chain != null && chain.length > 0) {
                    r.put("subject", chain[0].getSubjectX500Principal().getName());
                    r.put("issuer", chain[0].getIssuerX500Principal().getName());
                    r.put("notAfter", chain[0].getNotAfter().getTime());
                }
            }
            cb.success(r);
        } catch (KeyChainException e) {
            fail(cb, KEYCHAIN_ERROR, "Fout bij het ophalen van het certificaat: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            fail(cb, KEYCHAIN_ERROR, "Ophalen van het certificaat is onderbroken.");
        } catch (JSONException e) {
            fail(cb, KEYCHAIN_ERROR, e.getMessage());
        }
    }

    private void requestAccess(final String alias, final AccessResult result) {
        final Activity activity = cordova.getActivity();
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                KeyChain.choosePrivateKeyAlias(activity, new KeyChainAliasCallback() {
                    @Override
                    public void alias(String chosen) {
                        if (chosen == null) {
                            result.denied();
                        } else {
                            result.granted(chosen);
                        }
                    }
                }, KEY_TYPES, null, null, alias);
            }
        });
    }

    // ---------------------------------------------------------------------------------------------

    /** Het ondertekende bericht: ASCII(CONTEXT_PREFIX) + nonce-bytes. */
    static byte[] buildMessage(byte[] nonce) {
        byte[] prefix = CONTEXT_PREFIX.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] message = new byte[prefix.length + nonce.length];
        System.arraycopy(prefix, 0, message, 0, prefix.length);
        System.arraycopy(nonce, 0, message, prefix.length, nonce.length);
        return message;
    }

    private static String signatureAlgorithm(PrivateKey key) {
        String a = key.getAlgorithm();
        if ("RSA".equalsIgnoreCase(a)) return "SHA256withRSA";
        if ("EC".equalsIgnoreCase(a)) return "SHA256withECDSA";
        return null;
    }

    private static String stringArg(JSONArray args, int i) {
        if (args.length() <= i || args.isNull(i)) return "";
        return args.optString(i, "").trim();
    }

    private static void fail(CallbackContext cb, String code, String message) {
        JSONObject e = new JSONObject();
        try {
            e.put("code", code);
            e.put("message", message);
        } catch (JSONException ignored) {
        }
        cb.error(e);
    }
}
