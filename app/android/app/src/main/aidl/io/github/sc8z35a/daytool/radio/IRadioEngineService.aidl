package io.github.sc8z35a.daytool.radio;

import io.github.sc8z35a.daytool.radio.IRadioEngineCallback;

interface IRadioEngineService {
    boolean isNativeAvailable();
    boolean isPlaying();
    boolean isRecording();
    int startPlayback(int stationId, int qualityTier);
    int stopAndPurge();
    int selectStation(int stationId);
    int setQualityTier(int qualityTier);
    int startAircheckRecording(String stationLabel);
    int stopAircheckRecording();
    int notifyPacksChanged();
    String pollTelemetryJson();
    void registerCallback(IRadioEngineCallback callback);
    void unregisterCallback(IRadioEngineCallback callback);
}
