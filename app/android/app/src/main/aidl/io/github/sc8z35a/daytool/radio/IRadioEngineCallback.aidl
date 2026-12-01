package io.github.sc8z35a.daytool.radio;

interface IRadioEngineCallback {
    oneway void onTelemetryJson(String json);
    oneway void onPlaybackStateChanged(boolean playing, boolean recording, String statusMessage);
    oneway void onAircheckFinalized(String displayName, String contentUri, int durationSec, int chapterCount);
    oneway void onError(String code, String message);
}
