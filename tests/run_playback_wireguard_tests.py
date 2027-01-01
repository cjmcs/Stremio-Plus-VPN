#!/usr/bin/env python3
"""Play HTTPS, HLS and DASH media with the real VLC Player through WireGuard.

Builds tests/test_playback_wireguard.cpp into the host application built with
the controlled host VLC registry (see "Test the VLC backend on Linux" in
BUILDING.md), generates legally distributable synthetic fixtures with FFmpeg,
builds the LD_PRELOAD egress audit and runs
native/wireguard_sidecar/playback_e2e_test.go with the production sidecar and a
userspace WireGuard provider. Results: build/tests/playback-wireguard/.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def ffmpeg(*arguments):
    subprocess.run(['ffmpeg', '-nostdin', '-y', '-hide_banner', '-loglevel', 'error', *map(str, arguments)],
                   check=True, timeout=300)


def fixtures(folder: Path):
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    (folder / 'subtitle.srt').write_text('1\n00:00:00,100 --> 00:00:05,800\nProtected subtitle cue.\n')
    video = ['-c:v', 'libx264', '-preset', 'ultrafast', '-g', '24', '-pix_fmt', 'yuv420p']
    ffmpeg('-f', 'lavfi', '-i', 'testsrc2=size=640x360:rate=24:duration=10',
           '-f', 'lavfi', '-i', 'sine=frequency=440:sample_rate=48000:duration=10',
           *video, '-c:a', 'aac', '-b:a', '96k', folder / 'progressive.mkv')
    source = folder / 'source.mp4'
    ffmpeg('-f', 'lavfi', '-i', 'testsrc2=size=640x360:rate=24:duration=8',
           '-f', 'lavfi', '-i', 'sine=frequency=660:sample_rate=48000:duration=8',
           *video, '-c:a', 'aac', '-b:a', '96k', source)
    # HLS: AES-128 on a separate key origin, separate audio rendition.
    hls = folder / 'hls'
    hls.mkdir()
    (hls / 'key.bin').write_bytes(os.urandom(16))
    (folder / 'keyinfo').write_text(f'https://keys.test/hls/key.bin\n{hls / "key.bin"}\n')
    ffmpeg('-i', source, '-map', '0:v', '-map', '0:a', '-c', 'copy', '-f', 'hls', '-hls_time', '1',
           '-hls_playlist_type', 'vod', '-hls_key_info_file', folder / 'keyinfo',
           '-hls_segment_filename', hls / '%v/seg%03d.ts', '-master_pl_name', 'master.m3u8',
           '-var_stream_map', 'v:0,agroup:aud,name:video a:0,agroup:aud,default:yes,language:eng,name:audio',
           hls / '%v/index.m3u8')
    if '#EXT-X-KEY:METHOD=AES-128' not in (hls / 'video/index.m3u8').read_text():
        raise SystemExit('FFmpeg did not encrypt the HLS fixture')
    # WebVTT subtitle rendition (FFmpeg's HLS muxer cannot combine it with
    # encryption). MPEG-TS timestamps start at 1.4 s (126000 ticks).
    subs = hls / 'subs'
    subs.mkdir()
    playlist = ['#EXTM3U', '#EXT-X-VERSION:3', '#EXT-X-TARGETDURATION:4', '#EXT-X-MEDIA-SEQUENCE:0',
                '#EXT-X-PLAYLIST-TYPE:VOD']
    for index, (start, end, text) in enumerate([(0, 4, 'Primo'), (4, 8, 'Secondo')]):
        (subs / f'sub{index:03d}.vtt').write_text(
            'WEBVTT\nX-TIMESTAMP-MAP=MPEGTS:126000,LOCAL:00:00:00.000\n\n'
            f'00:00:0{start}.100 --> 00:00:0{end - 1}.900\n{text} sottotitolo.\n')
        playlist += ['#EXTINF:4.000000,', f'sub{index:03d}.vtt']
    (subs / 'index.m3u8').write_text('\n'.join(playlist + ['#EXT-X-ENDLIST', '']))
    # DASH: separate video and audio adaptation sets plus a WebVTT track.
    dash = folder / 'dash'
    dash.mkdir()
    ffmpeg('-i', source, '-map', '0:v', '-map', '0:a', '-c', 'copy', '-f', 'dash', '-seg_duration', '1',
           '-use_template', '1', '-use_timeline', '1', '-adaptation_sets', 'id=0,streams=v id=1,streams=a',
           dash / 'manifest.mpd')
    (dash / 'subs').mkdir()
    for number, (start, end) in enumerate([(0, 4), (4, 8)], 1):
        (dash / f'subs/sub{number}.vtt').write_text(
            f'WEBVTT\n\n00:00:0{start}.100 --> 00:00:0{end - 1}.900\nDASH sottotitolo {number}.\n')
    # Live sources: 40 one-second video segments revealed over time.
    live = ['-f', 'lavfi', '-i', 'testsrc2=size=640x360:rate=24:duration=40', *video]
    (folder / 'hls-live').mkdir()
    ffmpeg(*live, '-f', 'hls', '-hls_time', '1', '-hls_playlist_type', 'vod',
           '-hls_segment_filename', folder / 'hls-live/seg%03d.ts', folder / 'hls-live/ffmpeg.m3u8')
    (folder / 'hls-live').joinpath('ffmpeg.m3u8').unlink()
    (folder / 'dash-live').mkdir()
    ffmpeg(*live, '-f', 'dash', '-seg_duration', '1', '-use_template', '1', '-use_timeline', '1',
           folder / 'dash-live/source.mpd')
    if not re.search(r'<S t="0" d="\d+" r="\d+"', (folder / 'dash-live/source.mpd').read_text()):
        raise SystemExit('Live DASH source does not have a uniform timeline')


def host_application(build: Path, vlc_root: Path):
    if not (vlc_root / 'static-host-vpn/link.rsp').is_file():
        raise SystemExit(f'Missing controlled host VLC registry in {vlc_root}. '
                         'See "Test the VLC backend on Linux" in BUILDING.md.')
    if not (build / 'CMakeFiles/stremio.dir/link.txt').is_file():
        subprocess.run(['cmake', '-S', str(ROOT), '-B', str(build), '-G', 'Unix Makefiles',
                        '-DSTREMIO_USE_LIBVLC=ON', '-DSTREMIO_VLC_VPN_RESTRICTED=ON',
                        f'-DSTREMIO_VLC_ROOT={vlc_root}'], check=True)
    subprocess.run(['cmake', '--build', str(build), '--parallel', os.environ.get('BUILD_JOBS', '2')], check=True)
    flags = (build / 'CMakeFiles/stremio.dir/flags.make').read_text()
    if 'STREMIO_VLC_VPN_RESTRICTED' not in flags:
        raise SystemExit('The host application was not built with the controlled VLC registry.')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--build', type=Path, default=ROOT / 'build/host-vlc')
    parser.add_argument('--vlc-root', type=Path, default=Path(os.environ.get('STREMIO_VLC_HOST_ROOT',
                                                                             ROOT / '.deps/vlc-host')))
    args = parser.parse_args()
    build, output = args.build.resolve(), ROOT / 'build/tests/playback-wireguard'
    output.mkdir(parents=True, exist_ok=True)
    host_application(build, args.vlc_root.resolve())
    link = shlex.split((build / 'CMakeFiles/stremio.dir/link.txt').read_text())
    main_object = 'CMakeFiles/stremio.dir/src/main.cpp.o'
    if main_object not in link:
        raise SystemExit('Host link command does not contain the expected main object.')
    compile_flags = []
    flags = (build / 'CMakeFiles/stremio.dir/flags.make').read_text()
    for variable in ('CXX_DEFINES', 'CXX_INCLUDES', 'CXX_FLAGS'):
        match = re.search(r'^' + variable + r' = (.*)$', flags, re.MULTILINE)
        if match:
            compile_flags += shlex.split(match[1])
    test_object = output / 'test_playback_wireguard.o'
    subprocess.run([link[0], *compile_flags, '-std=c++20', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                    '-Wno-missing-field-initializers', '-c', str(ROOT / 'tests/test_playback_wireguard.cpp'),
                    '-o', str(test_object)], check=True)
    binary = output / 'playback-wireguard'
    link[link.index(main_object)] = str(test_object)
    link[link.index('-o') + 1] = str(binary)
    subprocess.run(link, cwd=build, check=True)
    audit = output / 'egress-audit.so'
    cc = shlex.split(os.environ.get('CC', 'clang-18'))
    subprocess.run(cc + ['-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                         str(ROOT / 'tests/egress_audit.c'), '-ldl', '-o', str(audit)], check=True)
    media = output / 'fixtures'
    fixtures(media)
    report = output / 'results'
    report.mkdir(exist_ok=True)
    for old in report.glob('*.json'):
        old.unlink()
    subprocess.run(['go', 'test', '-count=1', '-v', '-timeout', '15m', '-run', '^TestPlaybackOverWireGuard$', '.'],
                   cwd=ROOT / 'native/wireguard_sidecar', check=True,
                   env=dict(os.environ, STREMIO_PLAYBACK_WG_TEST=str(binary), STREMIO_PLAYBACK_FIXTURES=str(media),
                            STREMIO_EGRESS_AUDIT=str(audit), STREMIO_E2E_REPORT=str(report)))
    for path in sorted(report.glob('*.json')):
        print(f'{path.name}: {path.read_text().strip()}')


if __name__ == '__main__':
    main()
