/*
 * SecureLockHCEService.java (endelig version)
 *
 * HCE = Host Card Emulation.
 * Lader Android-telefonen opfoere sig som et NFC-kort over for ESP32.
 *
 * VIGTIG RETTELSE ift. foerste version:
 * Android leverer SELECT AID-kommandoen (00 A4 04 00 ...) til
 * processCommandApdu naar ESP32 vaelger vores AID. Servicen SKAL
 * svare SW_OK (90 00) paa den, ellers afbrydes sessionen, foer
 * de rigtige kommandoer naar frem.
 *
 * Skal registreres i AndroidManifest.xml:
 *   <service android:name=".SecureLockHCEService"
 *       android:exported="true"
 *       android:permission="android.permission.BIND_NFC_SERVICE">
 *     <intent-filter>
 *       <action android:name="android.nfc.cardemulation.action.HOST_APDU_SERVICE"/>
 *     </intent-filter>
 *     <meta-data android:name="android.nfc.cardemulation.host_apdu_service"
 *         android:resource="@xml/apduservice"/>
 *   </service>
 *
 * res/xml/apduservice.xml (AID skal matche SECURELOCK_AID i main.py):
 *   <host-apdu-service xmlns:android="http://schemas.android.com/apk/res/android"
 *       android:description="@string/app_name"
 *       android:requireDeviceUnlock="false">
 *     <aid-group android:category="other" android:description="@string/app_name">
 *       <aid-filter android:name="F0010203040506"/>
 *     </aid-group>
 *   </host-apdu-service>
 */

package com.example.securelock;

import android.nfc.cardemulation.HostApduService;
import android.os.Bundle;
import android.util.Log;

public class SecureLockHCEService extends HostApduService {

    private static final String TAG = "SecureLockHCE";

    // APDU-kommandokoder (aftalt med main.py paa ESP32)
    private static final byte CMD_SELECT_AID    = (byte) 0xA4;
    private static final byte CMD_GET_USER_ID   = 0x01;
    private static final byte CMD_SET_NONCE     = 0x02;
    private static final byte CMD_GET_SIGNATURE = 0x03;

    // APDU-statusord
    private static final byte[] SW_OK        = {(byte) 0x90, 0x00};
    private static final byte[] SW_NOT_READY = {(byte) 0x64, 0x00}; // "proev igen"
    private static final byte[] SW_ERROR     = {(byte) 0x6F, 0x00};

    private static final String USER_ID = "mads";

    // Sessionstilstand
    private String currentNonce = null;
    private String currentSignature = null;

    @Override
    public byte[] processCommandApdu(byte[] apdu, Bundle extras) {
        if (apdu == null || apdu.length < 2) {
            return SW_ERROR;
        }

        byte command = apdu[1]; // INS-byten

        if (command == CMD_SELECT_AID) {
            // ESP32 har valgt vores AID - svar OK saa sessionen starter
            Log.d(TAG, "SELECT AID modtaget - session startet");
            currentNonce = null;
            currentSignature = null;
            return SW_OK;

        } else if (command == CMD_GET_USER_ID) {
            Log.d(TAG, "ESP32 beder om user_id");
            return buildResponse(USER_ID.getBytes());

        } else if (command == CMD_SET_NONCE) {
            if (apdu.length < 6) return SW_ERROR;
            int dataLength = apdu[4] & 0xFF;
            if (apdu.length < 5 + dataLength) return SW_ERROR;

            byte[] nonceBytes = new byte[dataLength];
            System.arraycopy(apdu, 5, nonceBytes, 0, dataLength);
            currentNonce = new String(nonceBytes);
            currentSignature = null;

            Log.d(TAG, "Modtaget nonce: " + currentNonce);

            // Bed MainActivity vise biometri-dialog og signere (asynkront)
            MainActivity activity = MainActivity.getActiveInstance();
            if (activity != null) {
                activity.signWithBiometrics(currentNonce, new MainActivity.SignatureCallback() {
                    @Override
                    public void onSigned(String signatureB64) {
                        currentSignature = signatureB64;
                        Log.d(TAG, "Signatur klar");
                    }
                    @Override
                    public void onError(String message) {
                        Log.e(TAG, "Signeringsfejl: " + message);
                        currentSignature = null;
                    }
                });
            } else {
                Log.e(TAG, "MainActivity ikke aktiv - aabn appen foerst");
                return SW_ERROR;
            }

            return SW_OK;

        } else if (command == CMD_GET_SIGNATURE) {
            if (currentSignature != null) {
                Log.d(TAG, "Sender signatur til ESP32");
                byte[] response = buildResponse(currentSignature.getBytes());
                currentNonce = null;
                currentSignature = null;
                return response;
            } else {
                // Biometri afventer - ESP32 poller igen om 300 ms
                return SW_NOT_READY;
            }
        }

        return SW_ERROR;
    }

    @Override
    public void onDeactivated(int reason) {
        Log.d(TAG, "NFC deaktiveret, aarsag: " + reason);
        currentNonce = null;
        currentSignature = null;
    }

    // ---------- Hjaelpefunktion ----------

    private byte[] buildResponse(byte[] data) {
        byte[] response = new byte[data.length + 2];
        System.arraycopy(data, 0, response, 0, data.length);
        response[data.length]     = SW_OK[0];
        response[data.length + 1] = SW_OK[1];
        return response;
    }
}