var exec = require('cordova/exec');

var SERVICE = 'PlusDeviceCert';

function normalizeError(error) {
    return function (e) {
        if (typeof error !== 'function') return;
        if (e && typeof e === 'object' && e.code) {
            error(e);
        } else {
            error({ code: 'PLUGIN_ERROR', message: String(e) });
        }
    };
}

function run(action, args, success, error) {
    if (typeof cordova === 'undefined' || cordova.platformId !== 'android') {
        normalizeError(error)({ code: 'NOT_SUPPORTED', message: 'Alleen ondersteund op Android.' });
        return;
    }
    exec(success, normalizeError(error), SERVICE, action, args);
}

module.exports = {
    /**
     * Ondertekent een nonce met de private key van het certificaat onder `alias`.
     * options: { alias: string, nonce: Base64-string, autoRequestAccess?: boolean (default true) }
     * success: { signature: Base64, certificate: Base64 (DER), algorithm: string, alias: string }
     * error:   { code: string, message: string }
     */
    signChallenge: function (options, success, error) {
        options = options || {};
        run('signChallenge', [options.alias || '', options.nonce || '', options.autoRequestAccess !== false], success, error);
    },

    /**
     * Vraagt eenmalig toegang tot het certificaat. Op een beheerd toestel kan de MDM dit stil toestaan.
     * options: { alias: string }
     * success: { alias: string }  (het gekozen alias)
     */
    requestAccess: function (options, success, error) {
        options = options || {};
        run('requestAccess', [options.alias || ''], success, error);
    },

    /**
     * Controleert zonder dialoog of de app toegang heeft tot het certificaat.
     * options: { alias: string }
     * success: { alias, accessible: boolean, subject?, issuer?, notAfter? (ms sinds epoch) }
     */
    getStatus: function (options, success, error) {
        options = options || {};
        run('getStatus', [options.alias || ''], success, error);
    }
};
