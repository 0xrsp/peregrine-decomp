package com.peregrine.apk;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public class MainActivity extends Activity {
    private static final String TAG = "peregrine";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.main);
        TextView tv = findViewById(R.id.label);
        tv.setText(getString(R.string.app_name) + " " + Payloads.packed(3) + Payloads.sparse(70000));
        Log.i(TAG, "created " + Payloads.table().length);
        Runnable r = () -> Log.d(TAG, "lambda");
        r.run();
    }
}
