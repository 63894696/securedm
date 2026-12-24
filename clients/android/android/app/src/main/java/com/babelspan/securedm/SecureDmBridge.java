package com.babelspan.securedm;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * P0 原生能力：Android Keystore 加密存储 hub 凭据、分级系统通知、App 锁定。
 * 凭据不进 WebView localStorage。
 */
@CapacitorPlugin(name = "SecureDmBridge")
public class SecureDmBridge extends Plugin {
    private static final String TAG = "SecureDmBridge";
    private static final String ALIAS = "securedm_hub_cfg_key";
    private static final String PREFS = "securedm_secure_cfg";
    private static final String FIELD = "blob";
    private static final String CHANNEL = "securedm_dm";

    private static SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(ALIAS)) {
            return (SecretKey) ks.getKey(ALIAS, null);
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build();
        kg.init(spec);
        return kg.generateKey();
    }

    private static String encrypt(String plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key());
        byte[] iv = c.getIV();
        byte[] ct = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return Base64.encodeToString(out, Base64.NO_WRAP);
    }

    private static String decrypt(String blob) throws Exception {
        byte[] raw = Base64.decode(blob, Base64.NO_WRAP);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, raw, 0, 12));
        return new String(c.doFinal(raw, 12, raw.length - 12), StandardCharsets.UTF_8);
    }

    static boolean storeConfig(Context ctx, String url, String token) {
        if (url == null || url.isEmpty() || token == null || token.isEmpty()) return false;
        try {
            JSObject cfg = new JSObject();
            cfg.put("url", url);
            cfg.put("token", token);
            SharedPreferences p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            p.edit().putString(FIELD, encrypt(cfg.toString())).apply();
            return true;
        } catch (Exception e) {
            Log.e(TAG, "storeConfig", e);
            return false;
        }
    }

    @PluginMethod
    public void saveConfig(PluginCall call) {
        String url = call.getString("url", "");
        String token = call.getString("token", "");
        if (url.isEmpty() || token.isEmpty()) {
            call.reject("url and token required");
            return;
        }
        if (storeConfig(getContext(), url, token)) {
            call.resolve(new JSObject().put("ok", true));
        } else {
            call.reject("keystore_save_failed");
        }
    }

    static String loadConfigJson(Context ctx) {
        SharedPreferences p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String blob = p.getString(FIELD, "");
        if (blob == null || blob.isEmpty()) return "{\"url\":\"\",\"token\":\"\"}";
        try {
            return decrypt(blob);
        } catch (Exception e) {
            Log.e(TAG, "loadConfigJson", e);
            return "{\"url\":\"\",\"token\":\"\"}";
        }
    }

    static void postNotification(Context ctx, String title, String body) {
        NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(new NotificationChannel(
                    CHANNEL, "密信消息", NotificationManager.IMPORTANCE_DEFAULT));
        }
        Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(ctx, CHANNEL)
                : new Notification.Builder(ctx);
        b.setContentTitle(title == null ? "密信" : title)
                .setContentText(body == null ? "你有一条新私信" : body)
                .setSmallIcon(android.R.drawable.sym_def_app_icon)
                .setAutoCancel(true);
        nm.notify((int) (System.currentTimeMillis() & 0x7fffffff), b.build());
    }

    @PluginMethod
    public void getConfig(PluginCall call) {
        try {
            call.resolve(new JSObject(loadConfigJson(getContext())));
        } catch (Exception e) {
            call.resolve(new JSObject().put("url", "").put("token", ""));
        }
    }

    @PluginMethod
    public void notify(PluginCall call) {
        postNotification(getContext(), call.getString("title", "密信"), call.getString("body", "你有一条新私信"));
        call.resolve(new JSObject().put("ok", true));
    }

    @PluginMethod
    public void lock(PluginCall call) {
        // P0：把应用退到后台，需重新打开；P1 接续 BiometricPrompt 解锁。
        getActivity().moveTaskToBack(true);
        call.resolve(new JSObject().put("ok", true));
    }

    @PluginMethod
    public void getDeviceInfo(PluginCall call) {
        JSObject r = new JSObject();
        r.put("model", Build.MODEL);
        r.put("sdk", Build.VERSION.SDK_INT);
        call.resolve(r);
    }
}
