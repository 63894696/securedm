package com.babelspan.securedm;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.JavascriptInterface;

import com.getcapacitor.BridgeActivity;
import org.json.JSONObject;

public class MainActivity extends BridgeActivity {
    /** 直接注入 WebView 的原生桥，避免 Capacitor 插件清单注入时序问题。 */
    public class SecureDmJsBridge {
        private final Context ctx;
        SecureDmJsBridge(Context c) { ctx = c; }

        @JavascriptInterface
        public String getConfig() {
            return SecureDmBridge.loadConfigJson(ctx);
        }

        @JavascriptInterface
        public boolean saveConfig(String url, String token) {
            return SecureDmBridge.storeConfig(ctx, url, token);
        }

        @JavascriptInterface
        public void notify(String title, String body) {
            SecureDmBridge.postNotification(ctx, title, body);
        }

        @JavascriptInterface
        public void lock() {
            moveTaskToBack(true);
        }
    }

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getBridge().getWebView().addJavascriptInterface(new SecureDmJsBridge(this), "SecureDmBridge");
        // 扫码/开发配对：securedm://hub?url=<hub>&token=<token>
        Intent i = getIntent();
        if (i != null && Intent.ACTION_VIEW.equals(i.getAction())) {
            Uri u = i.getData();
            if (u != null && "securedm".equals(u.getScheme()) && "hub".equals(u.getHost())) {
                SecureDmBridge.storeConfig(getApplicationContext(),
                        u.getQueryParameter("url"), u.getQueryParameter("token"));
            }
        }
    }
}
