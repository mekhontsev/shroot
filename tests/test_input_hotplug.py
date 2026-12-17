#!/usr/bin/env python3
"""SDL hotplug through real libudev and guest-private uinput, no video needed."""
import ctypes as c
import subprocess
import time

sdl = c.CDLL("libSDL2-2.0.so.0")
sdl.SDL_JoystickOpen.argtypes = [c.c_int]
sdl.SDL_JoystickOpen.restype = c.c_void_p
sdl.SDL_JoystickName.argtypes = [c.c_void_p]
sdl.SDL_JoystickName.restype = c.c_char_p
sdl.SDL_JoystickNameForIndex.argtypes = [c.c_int]
sdl.SDL_JoystickNameForIndex.restype = c.c_char_p
sdl.SDL_JoystickInstanceID.argtypes = [c.c_void_p]
sdl.SDL_JoystickInstanceID.restype = c.c_int32
sdl.SDL_JoystickClose.argtypes = [c.c_void_p]
if sdl.SDL_Init(0x200 | 0x4000) != 0:
    raise RuntimeError("Cannot initialize SDL joystick events")
name = b"Shroot virtual gamepad"
event = (c.c_uint64 * 7)()
while sdl.SDL_PollEvent(event):
    pass
child = subprocess.Popen(["/fixture/input-guest", "--hotplug"], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
pad = None


def wait_kind(kind, matches):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        # EVENT_WAIT: SDL's device publication/removal, bounded on failure.
        remaining = max(1, int((deadline - time.monotonic()) * 1000))
        if sdl.SDL_WaitEventTimeout(event, remaining) and event[0] & 0xFFFFFFFF == kind:
            which = c.c_int32.from_buffer(event, 8).value
            if matches(which):
                return which
    raise AssertionError(f"SDL device event {kind:x} was not delivered")


try:
    # Added events carry a device index; removed events carry an instance ID.
    index = wait_kind(0x605, lambda i: sdl.SDL_JoystickNameForIndex(i) == name)
    pad = sdl.SDL_JoystickOpen(index)
    if not pad or sdl.SDL_JoystickName(pad) != name:
        raise RuntimeError("Cannot open the fixture joystick")
    instance = sdl.SDL_JoystickInstanceID(pad)
    if instance < 0:
        raise RuntimeError("Cannot identify the fixture joystick")
    print("SDL ADD: virtual gamepad discovered and opened", flush=True)
    child.stdin.write("1")
    child.stdin.flush()
    wait_kind(0x606, lambda i: i == instance)
    output = child.communicate(timeout=10)[0]
    print(output, end="", flush=True)
    if child.returncode or not output.startswith("CREATED") or "PASS guest uinput" not in output:
        raise RuntimeError(f"uinput fixture failed: {child.returncode}")
    print("PASS SDL/libudev: live add, open, remove", flush=True)
finally:
    if child.poll() is None:
        child.kill()
    child.wait()
    if pad:
        sdl.SDL_JoystickClose(pad)
    sdl.SDL_Quit()
