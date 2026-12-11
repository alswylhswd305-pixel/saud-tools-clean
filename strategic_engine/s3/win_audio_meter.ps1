# Read-only Windows audio meter (Salem, 2026-12-09). Only Get* calls on Core Audio: no volume/mute/device is changed.
# Samples every 250 ms for $Secs: default render endpoint peak/volume/mute, and the audio session of process $ProcName
# (peak, volume, mute). Output CSV $Out. Own code, C# compiled in memory by Add-Type (part of Windows PowerShell).
param([int]$Secs = 100, [string]$ProcName = "SAUD_PS3_BCES00301_det1a2", [string]$Out = "meter.csv")
$src = @"
using System; using System.Runtime.InteropServices;
namespace SalemMeter {
[ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")] class MMDeviceEnumeratorCo {}
[ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDeviceEnumerator { int EnumAudioEndpoints(int f, int m, out IntPtr c); int GetDefaultAudioEndpoint(int flow, int role, out IMMDevice d); }
[ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDevice { int Activate(ref Guid iid, int ctx, IntPtr p, [MarshalAs(UnmanagedType.IUnknown)] out object o);
  int OpenPropertyStore(int a, out IntPtr p); int GetId([MarshalAs(UnmanagedType.LPWStr)] out string id); int GetState(out int s); }
[ComImport, Guid("C02216F6-8C67-4B5B-9D00-D008E73E0064"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioMeterInformation { int GetPeakValue(out float p); }
[ComImport, Guid("5CDF2C82-841E-4546-9722-0CF74078229A"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioEndpointVolume { int RegisterControlChangeNotify(IntPtr a); int UnregisterControlChangeNotify(IntPtr a); int GetChannelCount(out int c);
  int SetMasterVolumeLevel(float a, IntPtr g); int SetMasterVolumeLevelScalar(float a, IntPtr g); int GetMasterVolumeLevel(out float a);
  int GetMasterVolumeLevelScalar(out float a); int SetChannelVolumeLevel(int c, float a, IntPtr g); int SetChannelVolumeLevelScalar(int c, float a, IntPtr g);
  int GetChannelVolumeLevel(int c, out float a); int GetChannelVolumeLevelScalar(int c, out float a); int SetMute(bool m, IntPtr g);
  int GetMute([MarshalAs(UnmanagedType.Bool)] out bool m); }
[ComImport, Guid("77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioSessionManager2 { int GetAudioSessionControl(IntPtr g, int f, out IntPtr c); int GetSimpleAudioVolume(IntPtr g, int f, out IntPtr v);
  int GetSessionEnumerator(out IAudioSessionEnumerator e); }
[ComImport, Guid("E2F5BB11-0570-40CA-ACDD-3AA01277DEE8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioSessionEnumerator { int GetCount(out int n); int GetSession(int i, out IAudioSessionControl2 s); }
[ComImport, Guid("bfb7ff88-7239-4fc9-8fa2-07c950be9c6d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioSessionControl2 { int GetState(out int s); int GetDisplayName(out IntPtr n); int SetDisplayName(IntPtr a, IntPtr b);
  int GetIconPath(out IntPtr p); int SetIconPath(IntPtr a, IntPtr b); int GetGroupingParam(out Guid g); int SetGroupingParam(IntPtr a, IntPtr b);
  int RegisterAudioSessionNotification(IntPtr a); int UnregisterAudioSessionNotification(IntPtr a);
  int GetSessionIdentifier(out IntPtr s); int GetSessionInstanceIdentifier(out IntPtr s); int GetProcessId(out uint pid); }
[ComImport, Guid("87CE5498-68D6-44E5-9215-6F4CA6D6B1B6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface ISimpleAudioVolume { int SetMasterVolume(float v, IntPtr g); int GetMasterVolume(out float v); int SetMute(bool m, IntPtr g);
  int GetMute([MarshalAs(UnmanagedType.Bool)] out bool m); }
public static class M {
  static IMMDevice Dev() { var e = (IMMDeviceEnumerator)(new MMDeviceEnumeratorCo()); IMMDevice d; Marshal.ThrowExceptionForHR(e.GetDefaultAudioEndpoint(0, 1, out d)); return d; }
  static object Act(IMMDevice d, string iid) { Guid g = new Guid(iid); object o; Marshal.ThrowExceptionForHR(d.Activate(ref g, 23, IntPtr.Zero, out o)); return o; }
  public static string Sample(uint[] pids) {
    var d = Dev(); string id; d.GetId(out id);
    float ep; ((IAudioMeterInformation)Act(d, "C02216F6-8C67-4B5B-9D00-D008E73E0064")).GetPeakValue(out ep);
    var ev = (IAudioEndpointVolume)Act(d, "5CDF2C82-841E-4546-9722-0CF74078229A"); float vol; bool mute; ev.GetMasterVolumeLevelScalar(out vol); ev.GetMute(out mute);
    var sm = (IAudioSessionManager2)Act(d, "77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F"); IAudioSessionEnumerator en; sm.GetSessionEnumerator(out en);
    int n; en.GetCount(out n); string game = "none";
    for (int i = 0; i < n; i++) { IAudioSessionControl2 s; en.GetSession(i, out s); uint pid; s.GetProcessId(out pid);
      if (Array.IndexOf(pids, pid) >= 0) { int st; s.GetState(out st); string gps = "err", gvs = "err", gms = "err";
        try { float gp; ((IAudioMeterInformation)s).GetPeakValue(out gp); gps = gp.ToString("F4"); } catch (Exception) {}
        try { float gv; bool gm; var sv = (ISimpleAudioVolume)s; sv.GetMasterVolume(out gv); sv.GetMute(out gm); gvs = gv.ToString("F3"); gms = gm.ToString(); } catch (Exception) {}
        game = String.Format("{0},{1},{2},{3}", st, gps, gvs, gms); } }
    return String.Format("{0:F4},{1:F3},{2},{3},{4}", ep, vol, mute, game == "none" ? "none,,," : game, id);
  } } }
"@
Add-Type -TypeDefinition $src -Language CSharp
"t,endpoint_peak,endpoint_vol,endpoint_mute,game_session_state,game_peak,game_vol,game_mute,endpoint_id" | Out-File $Out -Encoding utf8
$t0 = Get-Date
while (((Get-Date) - $t0).TotalSeconds -lt $Secs) {
  $pids = @(Get-Process -Name $ProcName -ErrorAction SilentlyContinue | % { [uint32]$_.Id })
  if ($pids.Count -eq 0) { $pids = @([uint32]4294967295) }
  try { $row = [SalemMeter.M]::Sample([uint32[]]$pids) } catch { $row = "ERR $($_.Exception.Message)" }
  ("{0:F2},{1}" -f ((Get-Date) - $t0).TotalSeconds, $row) | Out-File $Out -Append -Encoding utf8
  Start-Sleep -Milliseconds 250
}
