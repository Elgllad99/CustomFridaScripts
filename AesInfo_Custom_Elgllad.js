/*
frida_hook.js
Usage:
  # attach to running app:
  frida -U -n com.qoodz.pos -l frida_hook.js


Notes:
- Requires Frida on device and host.
- Logs will appear in your terminal. Redirect to a file if you want: frida ... > output.txt
*/

'use strict';

function hexdumpArrayBuffer(buf) {
    var a = new Uint8Array(buf);
    var s = [];
    for (var i = 0; i < a.length; i++) {
        var h = a[i].toString(16);
        if (h.length === 1) h = '0' + h;
        s.push(h);
    }
    return s.join('');
}

function b64(bytes) {
    // bytes can be ArrayBuffer or Uint8Array
    var bin = '';
    var u8 = (bytes instanceof Uint8Array) ? bytes : new Uint8Array(bytes);
    for (var i = 0; i < u8.length; i++) {
        bin += String.fromCharCode(u8[i]);
    }
    return Java.use('android.util.Base64').encodeToString(bin, 0);
}

function tryHookNative(symbol) {
    try {
        var addr = Module.findExportByName(null, symbol);
        if (addr) {
            console.log('[+] native symbol found:', symbol, 'at', addr);
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    this._name = symbol;
                    this._args = args;
                    console.log('    -> ' + symbol + ' onEnter');
                },
                onLeave: function (ret) {
                    console.log('    <- ' + symbol + ' onLeave; ret=' + ret);
                }
            });
            return true;
        } else {
            // try common libs e.g., libcrypto.so
            var libs = ['libcrypto.so','libssl.so','libboringssl.so','libnative-lib.so','libapp.so'];
            for (var i=0;i<libs.length;i++){
                var a = Module.findExportByName(libs[i], symbol);
                if(a){
                    console.log('[+] native symbol found:', symbol, 'in', libs[i], 'at', a);
                    Interceptor.attach(a, {
                        onEnter: function (args) {
                            this._name = symbol;
                            console.log('    -> ' + symbol + ' onEnter (lib:' + libs[i] + ')');
                        },
                        onLeave: function (ret) {
                            console.log('    <- ' + symbol + ' onLeave (lib:' + libs[i] + ') ret=' + ret);
                        }
                    });
                    return true;
                }
            }
        }
    } catch (e) {
        // ignore
    }
    return false;
}

Java.perform(function () {
    console.log('[*] Java.perform start');

    // Hook SecretKeySpec constructor to capture raw key bytes if created in Java
    try {
        var SKS = Java.use('javax.crypto.spec.SecretKeySpec');
        SKS.$init.overload('[B', 'java.lang.String').implementation = function (keyBytes, alg) {
            try {
                var ka = Java.array('byte', keyBytes);
                var hex = hexdumpArrayBuffer(ka);
                console.log('[SecretKeySpec] alg=' + alg + ' keyLen=' + ka.length + ' hex=' + hex.substring(0, 160) + (hex.length>160? '...':''));
            } catch (e) {
                console.log('[SecretKeySpec] error dump key:', e);
            }
            return this.$init(keyBytes, alg);
        };
        console.log('[+] Hooked javax.crypto.spec.SecretKeySpec ctor');
    } catch (e) {
        console.log('[-] SecretKeySpec hook failed:', e);
    }

    // Hook Cipher.init to capture mode and IV (if provided)
    try {
        var Cipher = Java.use('javax.crypto.Cipher');
        // init(int opmode, Key key, AlgorithmParameterSpec params)
        Cipher.init.overload('int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec').implementation = function (opmode, key, params) {
            try {
                var keyClass = key ? key.getClass().getName() : 'null';
                console.log('[Cipher.init] opmode=' + opmode + ' keyClass=' + keyClass + ' params=' + params);
                if (params) {
                    // likely IvParameterSpec
                    var ivSpec = Java.cast(params, Java.use('javax.crypto.spec.IvParameterSpec'));
                    var iv = ivSpec.getIV();
                    var ivarr = Java.array('byte', iv);
                    console.log('  IV hex=' + hexdumpArrayBuffer(ivarr));
                }
                // if key is SecretKeySpec, try to inspect
                try {
                    var kname = key.getClass().getName();
                    if (kname.indexOf('SecretKeySpec') !== -1) {
                        // call key.getEncoded()
                        var encoded = key.getEncoded();
                        var encArr = Java.array('byte', encoded);
                        console.log('  key.getEncoded() hex=' + hexdumpArrayBuffer(encArr).substring(0,160) + (hexdumpArrayBuffer(encArr).length>160?'...':''));
                    }
                } catch (ke) { /* ignore */ }
            } catch (e) {
                console.log('[Cipher.init] error:', e);
            }
            return this.init.overload('int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec').call(this, opmode, key, params);
        };

        // Also override init(int opmode, Key key, byte[] iv) -- some implementations
        try {
            Cipher.init.overload('int', 'java.security.Key', '[B').implementation = function (opmode, key, ivbytes) {
                try {
                    var hex = hexdumpArrayBuffer(ivbytes);
                    console.log('[Cipher.init] (int,Key,byte[]) opmode=' + opmode + ' iv=' + hex);
                } catch (ee) {}
                return this.init.overload('int', 'java.security.Key', '[B').call(this, opmode, key, ivbytes);
            };
        } catch (ee) {}

        // Hook doFinal variants to capture plaintext/ciphertext buffers
        try {
            Cipher.doFinal.overload('[B').implementation = function (inArr) {
                try {
                    var inhex = hexdumpArrayBuffer(inArr);
                    console.log('[Cipher.doFinal] input(hex,len=' + inArr.length + ') ' + inhex.substring(0,200) + (inhex.length>200?'...':''));
                } catch(e){}
                var out = this.doFinal.overload('[B').call(this, inArr);
                try {
                    var outh = hexdumpArrayBuffer(out);
                    console.log('[Cipher.doFinal] output(hex,len=' + out.length + ') ' + outh.substring(0,200) + (outh.length>200?'...':''));
                } catch (ee) {}
                return out;
            };
        } catch (e) {
            console.log('Cipher.doFinal([B]) hook failed:', e);
        }

        // doFinal(byte[], int, int)
        try {
            Cipher.doFinal.overload('[B', 'int', 'int').implementation = function (buf, off, len) {
                try {
                    var slice = Java.array('byte', Java.array('byte', buf).slice(off, off + len));
                    console.log('[Cipher.doFinal] buf slice input len=' + len + ' hex=' + hexdumpArrayBuffer(slice).substring(0,200));
                } catch(e){}
                var out = this.doFinal.overload('[B', 'int', 'int').call(this, buf, off, len);
                try {
                    console.log('[Cipher.doFinal] output len=' + out.length + ' hex=' + hexdumpArrayBuffer(out).substring(0,200));
                } catch (ee) {}
                return out;
            };
        } catch (e) {}

        console.log('[+] Hooked javax.crypto.Cipher.init & doFinal');
    } catch (e) {
        console.log('[-] Cipher hook failed:', e);
    }

    // Hook common Flutter Secure Storage plugin classes (try several common package names)
    var pluginCandidates = [
        'com.it_nomads.fluttersecurestorage.FlutterSecureStoragePlugin',
        'com.it_nomads.fluttersecurestorage.FlutterSecureStorage',
        'com.it_nomads.flutter_secure_storage.FlutterSecureStoragePlugin',
        'com.it_nomads.fluttersecurestorage.FlutterSecureStorage'
    ];
    pluginCandidates.forEach(function (cls) {
        try {
            var C = Java.use(cls);
            console.log('[+] Found plugin class:', cls);
            // try hooking read/write methods if present
            try {
                if (C.read) {
                    C.read.overload('java.lang.String', 'java.util.Map').implementation = function (key, options) {
                        console.log('[Plugin.read] key=' + key + ' options=' + options);
                        var res = this.read.overload('java.lang.String', 'java.util.Map').call(this, key, options);
                        console.log('[Plugin.read] result=' + res);
                        return res;
                    };
                }
            } catch (e) {}
            try {
                if (C.write) {
                    C.write.overload('java.lang.String', 'java.lang.String', 'java.util.Map').implementation = function (key, value, options) {
                        console.log('[Plugin.write] key=' + key + ' value(len)=' + (value ? value.length() : 'null') + ' options=' + options);
                        return this.write.overload('java.lang.String', 'java.lang.String', 'java.util.Map').call(this, key, value, options);
                    };
                }
            } catch (e) {}
        } catch (e) {
            // class not found -- that's okay
        }
    });

    // As fallback: hook Flutter engine MethodChannel handler (MethodChannel name patterns are many)
    try {
        var MethodChannel = Java.use('io.flutter.plugin.common.MethodChannel');
        MethodChannel.invokeMethod.overload('java.lang.String', 'java.lang.Object').implementation = function (method, args) {
            try {
                console.log('[MethodChannel.invokeMethod] method=' + method + ' args=' + args);
            } catch (e) {}
            return this.invokeMethod.overload('java.lang.String', 'java.lang.Object').call(this, method, args);
        };
        console.log('[+] Hooked io.flutter.plugin.common.MethodChannel.invokeMethod(String,Object)');
    } catch (e) {
        // ignore
    }

    // Optionally hook Android SharedPreferences getString to capture reads from prefs
    try {
        var SharedPrefs = Java.use('android.content.SharedPreferences');
        SharedPrefs.getString.overload('java.lang.String', 'java.lang.String').implementation = function (k, def) {
            var v = this.getString.overload('java.lang.String', 'java.lang.String').call(this, k, def);
            try {
                if (v !== null && v.length > 0) {
                    console.log('[SharedPreferences.getString] key=' + k + ' value(len=' + v.length + ') snippet=' + (v.length>200 ? v.substring(0,200)+'...' : v));
                }
            } catch (e) {}
            return v;
        };
        console.log('[+] Hooked SharedPreferences.getString');
    } catch (e) {
        console.log('[-] SharedPreferences hook failed:', e);
    }

    console.log('[*] Finished Java hooks setup.');
});

// Native hooks (best-effort)
console.log('[*] Trying native hooks (OpenSSL / RSA / EVP / AES) ...');
var nativeSymbols = [
    'RSA_private_decrypt',
    'RSA_private_encrypt',
    'RSA_public_decrypt',
    'EVP_DecryptInit_ex',
    'EVP_DecryptUpdate',
    'EVP_DecryptFinal_ex',
    'EVP_EncryptInit_ex',
    'EVP_EncryptUpdate',
    'AES_cbc_encrypt',
    'AES_set_decrypt_key',
    'AES_set_encrypt_key'
];

nativeSymbols.forEach(function (sym) {
    var ok = tryHookNative(sym);
    if (!ok) {
        // try alternative names (BORINGSSL style sometimes)
        tryHookNative(sym + '_impl');
        tryHookNative('_' + sym);
    }
});

console.log('[*] Script loaded. Monitor the output for keys/IVs/plaintext.');
