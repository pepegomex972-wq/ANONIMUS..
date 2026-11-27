package com.unichat.app;
import android.app.Activity; import android.os.Bundle; import android.webkit.*; import android.view.*; import android.widget.*;
public class MainActivity extends Activity {
 WebView web; EditText url; 
 public void onCreate(Bundle b){super.onCreate(b); LinearLayout l=new LinearLayout(this); l.setOrientation(1);
 url=new EditText(this); url.setSingleLine(true); url.setHint("Servidor UniChat: https://tu-servidor"); url.setText(getPreferences(0).getString("url","")); Button go=new Button(this); go.setText("Conectar");
 web=new WebView(this); web.setLayoutParams(new LinearLayout.LayoutParams(-1,0,1)); WebSettings s=web.getSettings();s.setJavaScriptEnabled(true);s.setDomStorageEnabled(true);s.setMediaPlaybackRequiresUserGesture(false);
 web.setWebChromeClient(new WebChromeClient()); web.setWebViewClient(new WebViewClient());
 l.addView(url);l.addView(go);l.addView(web);setContentView(l);
 go.setOnClickListener(v->{String u=url.getText().toString().trim();if(!u.startsWith("http"))u="https://"+u;getPreferences(0).edit().putString("url",u).apply();web.loadUrl(u);});
 String saved=getPreferences(0).getString("url",""); if(!saved.isEmpty())web.loadUrl(saved);
 }
 public void onBackPressed(){if(web.canGoBack())web.goBack();else super.onBackPressed();}
}