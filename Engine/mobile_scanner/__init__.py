"""PC Security Toolkit mobile and wearable scanner (Owner-only, phase 1).

Phase 1 analyses, locally and read-only, an Android or Wear OS bug report that the device
user exported with Android's built-in tool. It never connects to a device, never installs
anything, never extracts the archive to disk and never uses the network. Collection
methods that are not approved are registered but disabled (see methods.py).

Standard library only. Not part of the Guest package.
"""
__version__ = "0.1.0-phase1"
