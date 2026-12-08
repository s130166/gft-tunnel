#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GFT 隧道服务端（单文件版，供 PaaS 部署用）

- 仅依赖 cryptography
- TLS 由平台终结，本进程监听明文 HTTP（GFT_PLAIN=1）
- 应用层仍有 ChaCha20-Poly1305 加密

启动：
    GFT_PLAIN=1 PORT=8000 GFT_PSK=b64:xxxx python gft_server.py --plain

本文件由 build_standalone.py 自动生成，请勿手改。
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
import types
from pathlib import Path

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:  # pragma: no cover
    print("缺少依赖：pip install cryptography", file=sys.stderr)
    raise

# ======================================================================
# 内联模块 1：proto —— 协议、密钥派生、加密帧
# （源码以 base64 嵌入，避免引号/反斜杠转义问题）
# ======================================================================
_PROTO_B64 = (
"IiIiCkdGVCDljY/orq7lsYIg4oCU4oCUIOaPoeaJi+OAgeWvhumSpea0vueUn+OAgeWKoOWvhuW4p+e8luino+eggeOAggoK"
"6K6+6K6h55uu5qCHCi0tLS0tLS0tCjEuIOS8oOi+k+W9ouaAgeS4juaZrumAmiB3c3Mg5rWB6YeP5LiA6Ie077yIVExTMS4z"
"ICsgV2ViU29ja2V077yJ77yM5L6/5LqO56m/6L+H5Lit6Ze06K6+5aSH44CCCjIuIOW6lOeUqOWxguWGjeWll+S4gOWxgiBB"
"RUFE77yM6Ziy5q2i6JC95Yiw5pyN5Yqh56uv5YmN572u55qE5Y+N5LujIC8gQ0ROIOS4iuiiq+ino+Wvhuafpeeci+OAggoz"
"LiDljZXmnaHpmqfpgZPlpJrot6/lpI3nlKjvvIhzdHJlYW0gaWTvvInvvIzpgb/lhY3mr4/kuKrnvZHpobXov57mjqXpg73l"
"gZrkuIDmrKEgVExTIOaPoeaJi+OAggo0LiDluKfplb/luqbpmo/mnLrloavlhYXvvIzmiZPmlaPplb/luqbmjIfnurnjgIIK"
"IiIiCgoKaW1wb3J0IGhhc2hsaWIKaW1wb3J0IGhtYWMKaW1wb3J0IG9zCmltcG9ydCBzZWNyZXRzCmltcG9ydCBzdHJ1Y3QK"
"CmZyb20gY3J5cHRvZ3JhcGh5Lmhhem1hdC5wcmltaXRpdmVzIGltcG9ydCBoYXNoZXMKZnJvbSBjcnlwdG9ncmFwaHkuaGF6"
"bWF0LnByaW1pdGl2ZXMuY2lwaGVycy5hZWFkIGltcG9ydCBDaGFDaGEyMFBvbHkxMzA1CmZyb20gY3J5cHRvZ3JhcGh5Lmhh"
"em1hdC5wcmltaXRpdmVzLmtkZi5oa2RmIGltcG9ydCBIS0RGCgojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0t"
"LS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0g5bi46YePCgpNQUdJQyA9IGIiR0ZUMSIKVkVSID0gMQoKIyDluKfn"
"sbvlnosKVF9DT05ORUNUID0gMHgwMiAgICAgICMgYyAtPiBzIDog6K+35rGC6L+e5o6l55uu5qCHClRfQ09OTkVDVF9PSyA9"
"IDB4MDMgICAjIHMgLT4gYyA6IOi/nuaOpee7k+aenApUX0RBVEEgPSAweDA0ICAgICAgICAgIyDlj4zlkJEgICA6IOi9veiN"
"twpUX0NMT1NFID0gMHgwNSAgICAgICAgIyDlj4zlkJEgICA6IOWNiuWFs+mXrQpUX1BJTkcgPSAweDA2ClRfUE9ORyA9IDB4"
"MDcKCiMg5Zyw5Z2A57G75Z6L77yI5LiOIFNPQ0tTNSDlr7npvZDvvIkKQVRZUF9WNCA9IDEKQVRZUF9ET01BSU4gPSAzCkFU"
"WVBfVjYgPSA0CgojIOaPoeaJi+e7k+aenApIU19PSyA9IDEKSFNfQkFEX1BTSyA9IDIKSFNfQkFEX1ZFUiA9IDMKSFNfQkFE"
"X01BR0lDID0gNAoKTUFYX0hFQURFUiA9IDggKiAxMDI0Ck1BWF9QQUQgPSA2NApNQVhfUEFZTE9BRCA9IDEgPDwgMjAgICAj"
"IOWNleW4p+aYjuaWh+S4iumZkO+8jOmYsuWGheWtmOaUvuWkpwoKCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0t"
"LS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSDlr4bpkqUKCmRlZiBkZXJpdmVfa2V5cyhwc2s6IGJ5dGVzLCBz"
"YWx0OiBieXRlcykgLT4gdHVwbGVbYnl0ZXMsIGJ5dGVzXToKICAgICIiIueUsemihOWFseS6q+WvhumSpSArIOmaj+acuiBz"
"YWx0IOa0vueUn+WHuuWPjOWQkeS8muivneWvhumSpeOAgiIiIgogICAgbWFzdGVyID0gSEtERigKICAgICAgICBhbGdvcml0"
"aG09aGFzaGVzLlNIQTI1NigpLAogICAgICAgIGxlbmd0aD02NCwKICAgICAgICBzYWx0PXNhbHQsCiAgICAgICAgaW5mbz1i"
"ImdmdC10dW5uZWwtdjEiLAogICAgKS5kZXJpdmUocHNrKQogICAgcmV0dXJuIG1hc3Rlcls6MzJdLCBtYXN0ZXJbMzI6XQoK"
"CmNsYXNzIENyeXB0b3I6CiAgICAiIiLljZXlkJEgQUVBRCDlsIHoo4XvvJrni6znq4vorqHmlbDlmajvvIxub25jZSDkuI3l"
"pI3nlKjjgIIiIiIKCiAgICBfX3Nsb3RzX18gPSAoImFlYWQiLCAiY3RyIikKCiAgICBkZWYgX19pbml0X18oc2VsZiwga2V5"
"OiBieXRlcykgLT4gTm9uZToKICAgICAgICBzZWxmLmFlYWQgPSBDaGFDaGEyMFBvbHkxMzA1KGtleSkKICAgICAgICBzZWxm"
"LmN0ciA9IDAKCiAgICBkZWYgX25vbmNlKHNlbGYpIC0+IGJ5dGVzOgogICAgICAgIG4gPSBiIlx4MDBceDAwXHgwMFx4MDAi"
"ICsgc2VsZi5jdHIudG9fYnl0ZXMoOCwgImJpZyIpCiAgICAgICAgc2VsZi5jdHIgKz0gMQogICAgICAgIGlmIHNlbGYuY3Ry"
"ID4gMHhGRkZGRkZGRkZGRkY6CiAgICAgICAgICAgIHJhaXNlIE92ZXJmbG93RXJyb3IoIm5vbmNlIGNvdW50ZXIgZXhoYXVz"
"dGVkLCByZWNvbm5lY3QgcmVxdWlyZWQiKQogICAgICAgIHJldHVybiBuCgogICAgZGVmIHNlYWwoc2VsZiwgcGxhaW50ZXh0"
"OiBieXRlcykgLT4gYnl0ZXM6CiAgICAgICAgcmV0dXJuIHNlbGYuYWVhZC5lbmNyeXB0KHNlbGYuX25vbmNlKCksIHBsYWlu"
"dGV4dCwgTm9uZSkKCiAgICBkZWYgb3BlbihzZWxmLCBjaXBoZXJ0ZXh0OiBieXRlcykgLT4gYnl0ZXM6CiAgICAgICAgcmV0"
"dXJuIHNlbGYuYWVhZC5kZWNyeXB0KHNlbGYuX25vbmNlKCksIGNpcGhlcnRleHQsIE5vbmUpCgoKY2xhc3MgQ2hhbm5lbDoK"
"ICAgICIiIuS4gOadoemap+mBk+S4iueahOaUtuWPkeWKoOWvhumAmumBk+OAgiIiIgoKICAgIGRlZiBfX2luaXRfXyhzZWxm"
"LCBwc2s6IGJ5dGVzLCBzYWx0OiBieXRlcywgaXNfY2xpZW50OiBib29sKSAtPiBOb25lOgogICAgICAgIGtfYzJzLCBrX3My"
"YyA9IGRlcml2ZV9rZXlzKHBzaywgc2FsdCkKICAgICAgICBpZiBpc19jbGllbnQ6CiAgICAgICAgICAgIHNlbGYudHggPSBD"
"cnlwdG9yKGtfYzJzKQogICAgICAgICAgICBzZWxmLnJ4ID0gQ3J5cHRvcihrX3MyYykKICAgICAgICBlbHNlOgogICAgICAg"
"ICAgICBzZWxmLnR4ID0gQ3J5cHRvcihrX3MyYykKICAgICAgICAgICAgc2VsZi5yeCA9IENyeXB0b3Ioa19jMnMpCgoKIyAt"
"LS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIOaPoeaJiwoK"
"ZGVmIGJ1aWxkX2hlbGxvKHBzazogYnl0ZXMsIHNhbHQ6IGJ5dGVzIHwgTm9uZSA9IE5vbmUpIC0+IHR1cGxlW2J5dGVzLCBi"
"eXRlc106CiAgICAiIiLlrqLmiLfnq6/pppbljIXvvJrmmI7mlofvvIzmkLrluKYgc2FsdCDkuI4gUFNLIOivgeaYjuOAgui/"
"lOWbniAo5oql5paHLCBzYWx0KeOAgiIiIgogICAgaWYgc2FsdCBpcyBOb25lOgogICAgICAgIHNhbHQgPSBzZWNyZXRzLnRv"
"a2VuX2J5dGVzKDMyKQogICAgaGVhZCA9IE1BR0lDICsgYnl0ZXMoW1ZFUl0pICsgc2FsdAogICAgcHJvb2YgPSBobWFjLm5l"
"dyhwc2ssIGhlYWQsIGhhc2hsaWIuc2hhMjU2KS5kaWdlc3QoKQogICAgcmV0dXJuIGhlYWQgKyBwcm9vZiwgc2FsdAoKCmRl"
"ZiBwYXJzZV9oZWxsbyhwc2s6IGJ5dGVzLCBkYXRhOiBieXRlcykgLT4gdHVwbGVbaW50LCBieXRlc106CiAgICAiIiLmnI3l"
"iqHnq6/op6PmnpDpppbljIXjgILov5Tlm54gKOeKtuaAgeeggSwgc2FsdCnjgIIiIiIKICAgIGlmIGxlbihkYXRhKSA8IGxl"
"bihNQUdJQykgKyAxICsgMzIgKyAzMjoKICAgICAgICByZXR1cm4gSFNfQkFEX01BR0lDLCBiIiIKICAgIGlmIGRhdGFbOjRd"
"ICE9IE1BR0lDOgogICAgICAgIHJldHVybiBIU19CQURfTUFHSUMsIGIiIgogICAgaWYgZGF0YVs0XSAhPSBWRVI6CiAgICAg"
"ICAgcmV0dXJuIEhTX0JBRF9WRVIsIGIiIgogICAgc2FsdCA9IGRhdGFbNTozN10KICAgIHByb29mID0gZGF0YVszNzo2OV0K"
"ICAgIGV4cGVjdCA9IGhtYWMubmV3KHBzaywgZGF0YVs6MzddLCBoYXNobGliLnNoYTI1NikuZGlnZXN0KCkKICAgIGlmIG5v"
"dCBobWFjLmNvbXBhcmVfZGlnZXN0KHByb29mLCBleHBlY3QpOgogICAgICAgIHJldHVybiBIU19CQURfUFNLLCBiIiIKICAg"
"IHJldHVybiBIU19PSywgc2FsdAoKCmRlZiBidWlsZF9oZWxsb19yZXBseShzdGF0dXM6IGludCkgLT4gYnl0ZXM6CiAgICBy"
"ZXR1cm4gTUFHSUMgKyBieXRlcyhbVkVSLCBzdGF0dXNdKQoKCmRlZiBwYXJzZV9oZWxsb19yZXBseShkYXRhOiBieXRlcykg"
"LT4gaW50OgogICAgaWYgbGVuKGRhdGEpIDwgNiBvciBkYXRhWzo0XSAhPSBNQUdJQzoKICAgICAgICByZXR1cm4gSFNfQkFE"
"X01BR0lDCiAgICBpZiBkYXRhWzRdICE9IFZFUjoKICAgICAgICByZXR1cm4gSFNfQkFEX1ZFUgogICAgcmV0dXJuIGRhdGFb"
"NV0KCgojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0g"
"5binCgpkZWYgcGFjayhjaGFuOiBDaGFubmVsLCBjdHlwZTogaW50LCBzaWQ6IGludCwgcGF5bG9hZDogYnl0ZXMgPSBiIiIs"
"IHBhZDogYm9vbCA9IFRydWUpIC0+IGJ5dGVzOgogICAgIiIi5oqK5LiA5p2h6YC76L6R5bin5omT5oiQ5a+G5paH44CCIiIi"
"CiAgICBwYWRsZW4gPSBzZWNyZXRzLnJhbmRiZWxvdyhNQVhfUEFEICsgMSkgaWYgcGFkIGVsc2UgMAogICAgcGxhaW4gPSAo"
"CiAgICAgICAgYnl0ZXMoW2N0eXBlXSkKICAgICAgICArIHN0cnVjdC5wYWNrKCI+SSIsIHNpZCAmIDB4RkZGRkZGRkYpCiAg"
"ICAgICAgKyBzdHJ1Y3QucGFjaygiPkgiLCBwYWRsZW4pCiAgICAgICAgKyBwYXlsb2FkCiAgICAgICAgKyAob3MudXJhbmRv"
"bShwYWRsZW4pIGlmIHBhZGxlbiBlbHNlIGIiIikKICAgICkKICAgIHJldHVybiBjaGFuLnR4LnNlYWwocGxhaW4pCgoKZGVm"
"IHVucGFjayhjaGFuOiBDaGFubmVsLCBibG9iOiBieXRlcykgLT4gdHVwbGVbaW50LCBpbnQsIGJ5dGVzXToKICAgICIiIuin"
"o+W8gOS4gOadoeWvhuaWh+W4p++8jOi/lOWbniAodHlwZSwgc2lkLCBwYXlsb2FkKeOAgiIiIgogICAgcGxhaW4gPSBjaGFu"
"LnJ4Lm9wZW4oYmxvYikKICAgIGlmIGxlbihwbGFpbikgPCA3OgogICAgICAgIHJhaXNlIFZhbHVlRXJyb3IoImZyYW1lIHRv"
"byBzaG9ydCIpCiAgICBjdHlwZSA9IHBsYWluWzBdCiAgICBzaWQgPSBzdHJ1Y3QudW5wYWNrKCI+SSIsIHBsYWluWzE6NV0p"
"WzBdCiAgICBwYWRsZW4gPSBzdHJ1Y3QudW5wYWNrKCI+SCIsIHBsYWluWzU6N10pWzBdCiAgICBlbmQgPSBsZW4ocGxhaW4p"
"IC0gcGFkbGVuCiAgICBpZiBlbmQgPCA3OgogICAgICAgIHJhaXNlIFZhbHVlRXJyb3IoImJhZCBwYWRkaW5nIGxlbmd0aCIp"
"CiAgICByZXR1cm4gY3R5cGUsIHNpZCwgcGxhaW5bNzplbmRdCgoKIyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0t"
"LS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIOWcsOWdgAoKZGVmIGVuY29kZV9hZGRyKGhvc3Q6IHN0ciwgcG9y"
"dDogaW50KSAtPiBieXRlczoKICAgICIiIuaKiuebruagh+WcsOWdgOe8lueggeS4uiBBVFlQICsgYWRkciArIHBvcnTjgIIi"
"IiIKICAgIGltcG9ydCBzb2NrZXQgYXMgX3MKCiAgICB0cnk6CiAgICAgICAgcGFja2VkID0gX3MuaW5ldF9wdG9uKF9zLkFG"
"X0lORVQsIGhvc3QpCiAgICAgICAgcmV0dXJuIGJ5dGVzKFtBVFlQX1Y0XSkgKyBwYWNrZWQgKyBzdHJ1Y3QucGFjaygiPkgi"
"LCBwb3J0KQogICAgZXhjZXB0IE9TRXJyb3I6CiAgICAgICAgcGFzcwogICAgdHJ5OgogICAgICAgIHBhY2tlZCA9IF9zLmlu"
"ZXRfcHRvbihfcy5BRl9JTkVUNiwgaG9zdCkKICAgICAgICByZXR1cm4gYnl0ZXMoW0FUWVBfVjZdKSArIHBhY2tlZCArIHN0"
"cnVjdC5wYWNrKCI+SCIsIHBvcnQpCiAgICBleGNlcHQgT1NFcnJvcjoKICAgICAgICBwYXNzCiAgICAjIOWfn+WQje+8mmlk"
"bmEgY29kZWMg5LiN5o6l5Y+XIGVycm9ycyDlj4LmlbDvvIzkuZ/kuI3mjqXlj5fkuIvliJLnur/nrYnvvIzlv4Xpobvlrrnp"
"lJnlm57pgIAKICAgIHJhdyA9IGIiIgogICAgaWYgbm90IGhvc3QuaXNhc2NpaSgpOgogICAgICAgIHRyeToKICAgICAgICAg"
"ICAgcmF3ID0gaG9zdC5lbmNvZGUoImlkbmEiKQogICAgICAgIGV4Y2VwdCBFeGNlcHRpb246CiAgICAgICAgICAgIHJhdyA9"
"IGIiIgogICAgaWYgbm90IHJhdzoKICAgICAgICByYXcgPSBob3N0LmVuY29kZSgidXRmLTgiLCAicmVwbGFjZSIpCiAgICBp"
"ZiBsZW4ocmF3KSA+IDI1NToKICAgICAgICByYWlzZSBWYWx1ZUVycm9yKCJkb21haW4gdG9vIGxvbmciKQogICAgcmV0dXJu"
"IGJ5dGVzKFtBVFlQX0RPTUFJTiwgbGVuKHJhdyldKSArIHJhdyArIHN0cnVjdC5wYWNrKCI+SCIsIHBvcnQpCgoKZGVmIGRl"
"Y29kZV9hZGRyKGJ1ZjogYnl0ZXMpIC0+IHR1cGxlW3N0ciwgaW50LCBpbnRdOgogICAgIiIi6Kej5p6QIEFUWVAg5Zyw5Z2A"
"77yM6L+U5ZueIChob3N0LCBwb3J0LCDmtojogJflrZfoioLmlbAp44CCIiIiCiAgICBpbXBvcnQgc29ja2V0IGFzIF9zCgog"
"ICAgaWYgbm90IGJ1ZjoKICAgICAgICByYWlzZSBWYWx1ZUVycm9yKCJlbXB0eSBhZGRyIikKICAgIGF0eXAgPSBidWZbMF0K"
"ICAgIGlmIGF0eXAgPT0gQVRZUF9WNDoKICAgICAgICBpZiBsZW4oYnVmKSA8IDc6CiAgICAgICAgICAgIHJhaXNlIFZhbHVl"
"RXJyb3IoInRydW5jYXRlZCBpcHY0IikKICAgICAgICByZXR1cm4gX3MuaW5ldF9udG9wKF9zLkFGX0lORVQsIGJ1ZlsxOjVd"
"KSwgc3RydWN0LnVucGFjaygiPkgiLCBidWZbNTo3XSlbMF0sIDcKICAgIGlmIGF0eXAgPT0gQVRZUF9WNjoKICAgICAgICBp"
"ZiBsZW4oYnVmKSA8IDE5OgogICAgICAgICAgICByYWlzZSBWYWx1ZUVycm9yKCJ0cnVuY2F0ZWQgaXB2NiIpCiAgICAgICAg"
"cmV0dXJuIF9zLmluZXRfbnRvcChfcy5BRl9JTkVUNiwgYnVmWzE6MTddKSwgc3RydWN0LnVucGFjaygiPkgiLCBidWZbMTc6"
"MTldKVswXSwgMTkKICAgIGlmIGF0eXAgPT0gQVRZUF9ET01BSU46CiAgICAgICAgaWYgbGVuKGJ1ZikgPCAyOgogICAgICAg"
"ICAgICByYWlzZSBWYWx1ZUVycm9yKCJ0cnVuY2F0ZWQgZG9tYWluIikKICAgICAgICBuID0gYnVmWzFdCiAgICAgICAgaWYg"
"bGVuKGJ1ZikgPCAyICsgbiArIDI6CiAgICAgICAgICAgIHJhaXNlIFZhbHVlRXJyb3IoInRydW5jYXRlZCBkb21haW4gYm9k"
"eSIpCiAgICAgICAgcmF3ID0gYnVmWzI6MiArIG5dCiAgICAgICAgdHJ5OgogICAgICAgICAgICBob3N0ID0gcmF3LmRlY29k"
"ZSgiaWRuYSIpCiAgICAgICAgZXhjZXB0IEV4Y2VwdGlvbjoKICAgICAgICAgICAgaG9zdCA9IHJhdy5kZWNvZGUoInV0Zi04"
"IiwgInJlcGxhY2UiKQogICAgICAgIHBvcnQgPSBzdHJ1Y3QudW5wYWNrKCI+SCIsIGJ1ZlsyICsgbjo0ICsgbl0pWzBdCiAg"
"ICAgICAgcmV0dXJuIGhvc3QsIHBvcnQsIDQgKyBuCiAgICByYWlzZSBWYWx1ZUVycm9yKGYidW5rbm93biBhdHlwIHthdHlw"
"fSIp"
)
_PROTO_SRC = base64.b64decode(_PROTO_B64).decode("utf-8")
_proto = types.ModuleType("proto")
_proto.__dict__["__name__"] = "proto"
exec(compile(_PROTO_SRC, "<inline-proto>", "exec"), _proto.__dict__)
sys.modules.setdefault("proto", _proto)
proto = _proto

# ======================================================================
# 内联模块 2：ws —— WebSocket 实现
# ======================================================================
_WS_B64 = (
"IiIiCuacgOWwj+WPr+eUqOeahCBSRkM2NDU1IFdlYlNvY2tldCDlrp7njrDvvIjku4XpnIDopoHnmoTog73lipvvvInjgIIK"
"CuS5i+aJgOS7peS4jeeUqOesrOS4ieaWuSB3cyDlupPvvJoKLSDmnI3liqHnq6/opoHog73mjILlnKjkuIDkuKrjgIznnIvo"
"tbfmnaXlg4/mma7pgJogQVBJ44CN55qEIDQ0MyDkuIrvvIzluKfooYzkuLrlv4Xpobvlj6/mjqfvvJsKLSDlrqLmiLfnq6/l"
"j6rpnIDopoEgYmluYXJ5IOW4pyArIOW/g+i3s++8jOiHquW4puWunueOsOWPr+S7peeyvuehruaOp+WItiBtYXNrIOS4juWI"
"hueJh++8mwotIOmbtuS+nei1lu+8jOaLt+WIsCBWUFMg5LiK5bCx6IO96LeR44CCCiIiIgoKCmltcG9ydCBiYXNlNjQKaW1w"
"b3J0IGhhc2hsaWIKaW1wb3J0IG9zCmltcG9ydCBzb2NrZXQKaW1wb3J0IHN0cnVjdAppbXBvcnQgdGhyZWFkaW5nCgojIFJG"
"QzY0NTUgwqcxLjMg6KeE5a6a55qE5Zu65a6aIEdVSUTvvIhDbG91ZGZsYXJlIC8gbmdpbngg562J5Lit6Ze05bGC5Lya5Lil"
"5qC85qCh6aqM77yM5LiN6IO95YaZ6ZSZ77yJCl9XU19HVUlEID0gYiIyNThFQUZBNS1FOTE0LTQ3REEtOTVDQS1DNUFCMERD"
"ODVCMTEiCkdVSUQgPSBfV1NfR1VJRAoKT1BfQ09OVCA9IDB4MApPUF9URVhUID0gMHgxCk9QX0JJTiA9IDB4MgpPUF9DTE9T"
"RSA9IDB4OApPUF9QSU5HID0gMHg5Ck9QX1BPTkcgPSAweEEKCk1BWF9NU0cgPSA0IDw8IDIwICAjIOWNleadoSBXUyDmtojm"
"ga/kuIrpmZAgNE1CCgoKY2xhc3MgV1NFcnJvcihFeGNlcHRpb24pOgogICAgIiIi5o+h5omLL+W4p+mUmeivr+OAgnBhdGgg"
"5L+d55WZ6K+35rGC6Lev5b6E77yM5L6/5LqO5LiK5bGC5Lyq6KOF5oiQ5pmu6YCa56uZ54K544CCIiIiCgogICAgZGVmIF9f"
"aW5pdF9fKHNlbGYsIG1zZzogc3RyLCBwYXRoOiBzdHIgfCBOb25lID0gTm9uZSkgLT4gTm9uZToKICAgICAgICBzdXBlcigp"
"Ll9faW5pdF9fKG1zZykKICAgICAgICBzZWxmLnBhdGggPSBwYXRoCgoKZGVmIF9hY2NlcHRfa2V5KGtleTogYnl0ZXMpIC0+"
"IGJ5dGVzOgogICAgcmV0dXJuIGJhc2U2NC5iNjRlbmNvZGUoaGFzaGxpYi5zaGExKGtleSArIF9XU19HVUlEKS5kaWdlc3Qo"
"KSkKCgpjbGFzcyBXU0Nvbm46CiAgICAiIiLlnKjlt7Llu7rnq4vnmoQgc29ja2V077yI5Y+v5Lul5pivIFRMUyBzb2NrZXTv"
"vInkuIrmlLblj5EgV2ViU29ja2V0IOa2iOaBr+OAgiIiIgoKICAgIGRlZiBfX2luaXRfXyhzZWxmLCBzb2NrOiBzb2NrZXQu"
"c29ja2V0LCBpc19jbGllbnQ6IGJvb2wsIGluaXRpYWw6IGJ5dGVzID0gYiIiKSAtPiBOb25lOgogICAgICAgIHNlbGYuc29j"
"ayA9IHNvY2sKICAgICAgICBzZWxmLmlzX2NsaWVudCA9IGlzX2NsaWVudAogICAgICAgIHNlbGYuX2J1ZiA9IGJ5dGVhcnJh"
"eShpbml0aWFsKQogICAgICAgIHNlbGYuX3dsb2NrID0gdGhyZWFkaW5nLkxvY2soKQogICAgICAgIHNlbGYuY2xvc2VkID0g"
"RmFsc2UKCiAgICAjIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIOW6leWxggog"
"ICAgZGVmIF9maWxsKHNlbGYsIG46IGludCkgLT4gTm9uZToKICAgICAgICB3aGlsZSBsZW4oc2VsZi5fYnVmKSA8IG46CiAg"
"ICAgICAgICAgIGNodW5rID0gc2VsZi5zb2NrLnJlY3YobWF4KDY1NTM2LCBuIC0gbGVuKHNlbGYuX2J1ZikpKQogICAgICAg"
"ICAgICBpZiBub3QgY2h1bms6CiAgICAgICAgICAgICAgICByYWlzZSBXU0Vycm9yKCJjb25uZWN0aW9uIGNsb3NlZCBieSBw"
"ZWVyIikKICAgICAgICAgICAgc2VsZi5fYnVmICs9IGNodW5rCgogICAgZGVmIF9yZWFkX2V4YWN0KHNlbGYsIG46IGludCkg"
"LT4gYnl0ZXM6CiAgICAgICAgc2VsZi5fZmlsbChuKQogICAgICAgIG91dCA9IGJ5dGVzKHNlbGYuX2J1Zls6bl0pCiAgICAg"
"ICAgZGVsIHNlbGYuX2J1Zls6bl0KICAgICAgICByZXR1cm4gb3V0CgogICAgZGVmIF9zZW5kX2ZyYW1lKHNlbGYsIG9wY29k"
"ZTogaW50LCBwYXlsb2FkOiBieXRlcykgLT4gTm9uZToKICAgICAgICBpZiBzZWxmLmNsb3NlZDoKICAgICAgICAgICAgcmFp"
"c2UgV1NFcnJvcigid2Vic29ja2V0IGFscmVhZHkgY2xvc2VkIikKICAgICAgICBoZWFkID0gYnl0ZWFycmF5KCkKICAgICAg"
"ICBoZWFkLmFwcGVuZCgweDgwIHwgb3Bjb2RlKQogICAgICAgIG1hc2tfYml0ID0gMHg4MCBpZiBzZWxmLmlzX2NsaWVudCBl"
"bHNlIDB4MDAKICAgICAgICBuID0gbGVuKHBheWxvYWQpCiAgICAgICAgaWYgbiA8IDEyNjoKICAgICAgICAgICAgaGVhZC5h"
"cHBlbmQobWFza19iaXQgfCBuKQogICAgICAgIGVsaWYgbiA8IDY1NTM2OgogICAgICAgICAgICBoZWFkLmFwcGVuZChtYXNr"
"X2JpdCB8IDEyNikKICAgICAgICAgICAgaGVhZCArPSBzdHJ1Y3QucGFjaygiPkgiLCBuKQogICAgICAgIGVsc2U6CiAgICAg"
"ICAgICAgIGhlYWQuYXBwZW5kKG1hc2tfYml0IHwgMTI3KQogICAgICAgICAgICBoZWFkICs9IHN0cnVjdC5wYWNrKCI+USIs"
"IG4pCiAgICAgICAgaWYgc2VsZi5pc19jbGllbnQ6CiAgICAgICAgICAgIGtleSA9IG9zLnVyYW5kb20oNCkKICAgICAgICAg"
"ICAgaGVhZCArPSBrZXkKICAgICAgICAgICAgcGF5bG9hZCA9IGJ5dGVzKGIgXiBrZXlbaSAmIDNdIGZvciBpLCBiIGluIGVu"
"dW1lcmF0ZShwYXlsb2FkKSkKICAgICAgICB3aXRoIHNlbGYuX3dsb2NrOgogICAgICAgICAgICBzZWxmLnNvY2suc2VuZGFs"
"bChieXRlcyhoZWFkKSArIHBheWxvYWQpCgogICAgIyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0t"
"LS0tLS0tLS0tLSDlr7nlpJYKICAgIGRlZiBzZW5kKHNlbGYsIGRhdGE6IGJ5dGVzLCBvcGNvZGU6IGludCA9IE9QX0JJTikg"
"LT4gTm9uZToKICAgICAgICBzZWxmLl9zZW5kX2ZyYW1lKG9wY29kZSwgZGF0YSkKCiAgICBkZWYgc2VuZF90ZXh0KHNlbGYs"
"IHRleHQ6IHN0cikgLT4gTm9uZToKICAgICAgICBzZWxmLl9zZW5kX2ZyYW1lKE9QX1RFWFQsIHRleHQuZW5jb2RlKCkpCgog"
"ICAgZGVmIHJlY3Yoc2VsZikgLT4gYnl0ZXM6CiAgICAgICAgIiIi6K+75LiA5p2h5a6M5pW05raI5oGv77yI6Ieq5Yqo5aSE"
"55CG5YiG54mH5LiOIHBpbmcvcG9uZ++8ieOAgiIiIgogICAgICAgIHBhcnRzOiBsaXN0W2J5dGVzXSA9IFtdCiAgICAgICAg"
"dG90YWwgPSAwCiAgICAgICAgd2hpbGUgVHJ1ZToKICAgICAgICAgICAgYjAsIGIxID0gc2VsZi5fcmVhZF9leGFjdCgyKQog"
"ICAgICAgICAgICBmaW4gPSBiMCAmIDB4ODAKICAgICAgICAgICAgb3Bjb2RlID0gYjAgJiAweDBGCiAgICAgICAgICAgIG1h"
"c2tlZCA9IGIxICYgMHg4MAogICAgICAgICAgICBsZW5ndGggPSBiMSAmIDB4N0YKICAgICAgICAgICAgaWYgbGVuZ3RoID09"
"IDEyNjoKICAgICAgICAgICAgICAgIGxlbmd0aCA9IHN0cnVjdC51bnBhY2soIj5IIiwgc2VsZi5fcmVhZF9leGFjdCgyKSlb"
"MF0KICAgICAgICAgICAgZWxpZiBsZW5ndGggPT0gMTI3OgogICAgICAgICAgICAgICAgbGVuZ3RoID0gc3RydWN0LnVucGFj"
"aygiPlEiLCBzZWxmLl9yZWFkX2V4YWN0KDgpKVswXQogICAgICAgICAgICBpZiBsZW5ndGggPiBNQVhfTVNHOgogICAgICAg"
"ICAgICAgICAgcmFpc2UgV1NFcnJvcigid2Vic29ja2V0IG1lc3NhZ2UgdG9vIGxhcmdlIikKICAgICAgICAgICAga2V5ID0g"
"c2VsZi5fcmVhZF9leGFjdCg0KSBpZiBtYXNrZWQgZWxzZSBiIiIKICAgICAgICAgICAgcGF5bG9hZCA9IHNlbGYuX3JlYWRf"
"ZXhhY3QobGVuZ3RoKSBpZiBsZW5ndGggZWxzZSBiIiIKICAgICAgICAgICAgaWYgbWFza2VkOgogICAgICAgICAgICAgICAg"
"cGF5bG9hZCA9IGJ5dGVzKGIgXiBrZXlbaSAmIDNdIGZvciBpLCBiIGluIGVudW1lcmF0ZShwYXlsb2FkKSkKCiAgICAgICAg"
"ICAgIGlmIG9wY29kZSA9PSBPUF9DTE9TRToKICAgICAgICAgICAgICAgIHNlbGYuY2xvc2VkID0gVHJ1ZQogICAgICAgICAg"
"ICAgICAgcmFpc2UgV1NFcnJvcigicGVlciBzZW50IGNsb3NlIikKICAgICAgICAgICAgaWYgb3Bjb2RlID09IE9QX1BJTkc6"
"CiAgICAgICAgICAgICAgICB0cnk6CiAgICAgICAgICAgICAgICAgICAgc2VsZi5fc2VuZF9mcmFtZShPUF9QT05HLCBwYXls"
"b2FkKQogICAgICAgICAgICAgICAgZXhjZXB0IEV4Y2VwdGlvbjoKICAgICAgICAgICAgICAgICAgICBwYXNzCiAgICAgICAg"
"ICAgICAgICBjb250aW51ZQogICAgICAgICAgICBpZiBvcGNvZGUgPT0gT1BfUE9ORzoKICAgICAgICAgICAgICAgIGNvbnRp"
"bnVlCgogICAgICAgICAgICBwYXJ0cy5hcHBlbmQocGF5bG9hZCkKICAgICAgICAgICAgdG90YWwgKz0gbGVuKHBheWxvYWQp"
"CiAgICAgICAgICAgIGlmIHRvdGFsID4gTUFYX01TRzoKICAgICAgICAgICAgICAgIHJhaXNlIFdTRXJyb3IoIndlYnNvY2tl"
"dCBtZXNzYWdlIHRvbyBsYXJnZSIpCiAgICAgICAgICAgIGlmIGZpbjoKICAgICAgICAgICAgICAgIHJldHVybiBiIiIuam9p"
"bihwYXJ0cykKCiAgICBkZWYgY2xvc2Uoc2VsZikgLT4gTm9uZToKICAgICAgICBpZiBzZWxmLmNsb3NlZDoKICAgICAgICAg"
"ICAgcmV0dXJuCiAgICAgICAgdHJ5OgogICAgICAgICAgICBzZWxmLl9zZW5kX2ZyYW1lKE9QX0NMT1NFLCBiIiIpCiAgICAg"
"ICAgZXhjZXB0IEV4Y2VwdGlvbjoKICAgICAgICAgICAgcGFzcwogICAgICAgIHNlbGYuY2xvc2VkID0gVHJ1ZQogICAgICAg"
"IHRyeToKICAgICAgICAgICAgc2VsZi5zb2NrLmNsb3NlKCkKICAgICAgICBleGNlcHQgRXhjZXB0aW9uOgogICAgICAgICAg"
"ICBwYXNzCgoKIyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0t"
"LS0tLS0g5o+h5omLCgpkZWYgc2VydmVyX2hhbmRzaGFrZShzb2NrOiBzb2NrZXQuc29ja2V0LCBwYXRoOiBzdHIgfCBOb25l"
"ID0gTm9uZSkgLT4gdHVwbGVbV1NDb25uLCBkaWN0XToKICAgICIiIuacjeWKoeerr+WujOaIkCBIVFRQIFVwZ3JhZGXjgILo"
"v5Tlm54gKFdTQ29ubiwg6K+35rGC5aS05a2X5YW4KeOAgiIiIgogICAgYnVmID0gYiIiCiAgICB3aGlsZSBiIlxyXG5cclxu"
"IiBub3QgaW4gYnVmOgogICAgICAgIGNodW5rID0gc29jay5yZWN2KDQwOTYpCiAgICAgICAgaWYgbm90IGNodW5rOgogICAg"
"ICAgICAgICByYWlzZSBXU0Vycm9yKCJjbGllbnQgY2xvc2VkIGR1cmluZyBoYW5kc2hha2UiKQogICAgICAgIGJ1ZiArPSBj"
"aHVuawogICAgICAgIGlmIGxlbihidWYpID4gMTYgKiAxMDI0OgogICAgICAgICAgICByYWlzZSBXU0Vycm9yKCJoYW5kc2hh"
"a2UgaGVhZGVyIHRvbyBsYXJnZSIpCiAgICBoZWFkLCBfLCByZXN0ID0gYnVmLnBhcnRpdGlvbihiIlxyXG5cclxuIikKICAg"
"IGxpbmVzID0gaGVhZC5zcGxpdChiIlxyXG4iKQogICAgaWYgbm90IGxpbmVzOgogICAgICAgIHJhaXNlIFdTRXJyb3IoImVt"
"cHR5IHJlcXVlc3QiKQogICAgdHJ5OgogICAgICAgIG1ldGhvZCwgdGFyZ2V0LCBfdmVyID0gbGluZXNbMF0uc3BsaXQoYiIg"
"IiwgMikKICAgIGV4Y2VwdCBWYWx1ZUVycm9yOgogICAgICAgIHJhaXNlIFdTRXJyb3IoImJhZCByZXF1ZXN0IGxpbmUiKQoK"
"ICAgIHJlcV9wYXRoID0gdGFyZ2V0LmRlY29kZSgibGF0aW4tMSIsICJyZXBsYWNlIikuc3BsaXQoIj8iLCAxKVswXQoKICAg"
"IGhlYWRlcnM6IGRpY3Rbc3RyLCBzdHJdID0ge30KICAgIGZvciBsaW5lIGluIGxpbmVzWzE6XToKICAgICAgICBpZiBiIjoi"
"IG5vdCBpbiBsaW5lOgogICAgICAgICAgICBjb250aW51ZQogICAgICAgIGssIHYgPSBsaW5lLnNwbGl0KGIiOiIsIDEpCiAg"
"ICAgICAgaGVhZGVyc1trLnN0cmlwKCkuZGVjb2RlKCJsYXRpbi0xIikubG93ZXIoKV0gPSB2LnN0cmlwKCkuZGVjb2RlKCJs"
"YXRpbi0xIikKCiAgICBpZiBoZWFkZXJzLmdldCgidXBncmFkZSIsICIiKS5sb3dlcigpICE9ICJ3ZWJzb2NrZXQiOgogICAg"
"ICAgIHJhaXNlIFdTRXJyb3IoIm5vdCBhIHdlYnNvY2tldCB1cGdyYWRlIiwgcGF0aD1yZXFfcGF0aCkKICAgIGtleSA9IGhl"
"YWRlcnMuZ2V0KCJzZWMtd2Vic29ja2V0LWtleSIpCiAgICBpZiBub3Qga2V5OgogICAgICAgIHJhaXNlIFdTRXJyb3IoIm1p"
"c3Npbmcgc2VjLXdlYnNvY2tldC1rZXkiLCBwYXRoPXJlcV9wYXRoKQogICAgaWYgcGF0aCBpcyBub3QgTm9uZToKICAgICAg"
"ICBpZiByZXFfcGF0aCAhPSBwYXRoOgogICAgICAgICAgICByYWlzZSBXU0Vycm9yKGYidW5leHBlY3RlZCBwYXRoIHtyZXFf"
"cGF0aH0iLCBwYXRoPXJlcV9wYXRoKQoKICAgIGFjY2VwdCA9IF9hY2NlcHRfa2V5KGtleS5lbmNvZGUoImxhdGluLTEiKSkK"
"ICAgIHJlc3AgPSAoCiAgICAgICAgYiJIVFRQLzEuMSAxMDEgU3dpdGNoaW5nIFByb3RvY29sc1xyXG4iCiAgICAgICAgYiJV"
"cGdyYWRlOiB3ZWJzb2NrZXRcclxuIgogICAgICAgIGIiQ29ubmVjdGlvbjogVXBncmFkZVxyXG4iCiAgICAgICAgYiJTZWMt"
"V2ViU29ja2V0LUFjY2VwdDogIiArIGFjY2VwdCArIGIiXHJcblxyXG4iCiAgICApCiAgICBzb2NrLnNlbmRhbGwocmVzcCkK"
"ICAgIHJldHVybiBXU0Nvbm4oc29jaywgaXNfY2xpZW50PUZhbHNlLCBpbml0aWFsPXJlc3QpLCBoZWFkZXJzCgoKZGVmIGNs"
"aWVudF9oYW5kc2hha2Uoc29jazogc29ja2V0LnNvY2tldCwgaG9zdDogc3RyLCBwYXRoOiBzdHIsIG9yaWdpbjogc3RyIHwg"
"Tm9uZSA9IE5vbmUsCiAgICAgICAgICAgICAgICAgICAgIGV4dHJhX2hlYWRlcnM6IGRpY3Rbc3RyLCBzdHJdIHwgTm9uZSA9"
"IE5vbmUpIC0+IHR1cGxlW1dTQ29ubiwgZGljdF06CiAgICAiIiLlrqLmiLfnq6/lj5HotbcgSFRUUCBVcGdyYWRl44CC6L+U"
"5ZueIChXU0Nvbm4sIOWTjeW6lOWktOWtl+WFuCnjgIIiIiIKICAgIGtleSA9IGJhc2U2NC5iNjRlbmNvZGUob3MudXJhbmRv"
"bSgxNikpCiAgICBpZiBub3QgcGF0aC5zdGFydHN3aXRoKCIvIik6CiAgICAgICAgcGF0aCA9ICIvIiArIHBhdGgKICAgIGxp"
"bmVzID0gWwogICAgICAgIGYiR0VUIHtwYXRofSBIVFRQLzEuMSIsCiAgICAgICAgZiJIb3N0OiB7aG9zdH0iLAogICAgICAg"
"ICJVcGdyYWRlOiB3ZWJzb2NrZXQiLAogICAgICAgICJDb25uZWN0aW9uOiBVcGdyYWRlIiwKICAgICAgICBmIlNlYy1XZWJT"
"b2NrZXQtS2V5OiB7a2V5LmRlY29kZSgpfSIsCiAgICAgICAgIlNlYy1XZWJTb2NrZXQtVmVyc2lvbjogMTMiLAogICAgICAg"
"ICJBY2NlcHQ6ICovKiIsCiAgICAgICAgIkFjY2VwdC1MYW5ndWFnZTogemgtQ04semg7cT0wLjksZW47cT0wLjgiLAogICAg"
"ICAgICJDYWNoZS1Db250cm9sOiBuby1jYWNoZSIsCiAgICAgICAgIlByYWdtYTogbm8tY2FjaGUiLAogICAgXQogICAgaWYg"
"b3JpZ2luOgogICAgICAgIGxpbmVzLmFwcGVuZChmIk9yaWdpbjoge29yaWdpbn0iKQogICAgZm9yIGssIHYgaW4gKGV4dHJh"
"X2hlYWRlcnMgb3Ige30pLml0ZW1zKCk6CiAgICAgICAgbGluZXMuYXBwZW5kKGYie2t9OiB7dn0iKQogICAgcmVxID0gKCJc"
"clxuIi5qb2luKGxpbmVzKSArICJcclxuXHJcbiIpLmVuY29kZSgibGF0aW4tMSIpCiAgICBzb2NrLnNlbmRhbGwocmVxKQoK"
"ICAgIGJ1ZiA9IGIiIgogICAgd2hpbGUgYiJcclxuXHJcbiIgbm90IGluIGJ1ZjoKICAgICAgICBjaHVuayA9IHNvY2sucmVj"
"dig0MDk2KQogICAgICAgIGlmIG5vdCBjaHVuazoKICAgICAgICAgICAgcmFpc2UgV1NFcnJvcigic2VydmVyIGNsb3NlZCBk"
"dXJpbmcgaGFuZHNoYWtlIikKICAgICAgICBidWYgKz0gY2h1bmsKICAgICAgICBpZiBsZW4oYnVmKSA+IDE2ICogMTAyNDoK"
"ICAgICAgICAgICAgcmFpc2UgV1NFcnJvcigicmVzcG9uc2UgaGVhZGVyIHRvbyBsYXJnZSIpCiAgICBoZWFkLCBfLCByZXN0"
"ID0gYnVmLnBhcnRpdGlvbihiIlxyXG5cclxuIikKICAgIGxpbmVzID0gaGVhZC5zcGxpdChiIlxyXG4iKQogICAgc3RhdHVz"
"X2xpbmUgPSBsaW5lc1swXS5kZWNvZGUoImxhdGluLTEiLCAicmVwbGFjZSIpCiAgICBpZiAiMTAxIiBub3QgaW4gc3RhdHVz"
"X2xpbmU6CiAgICAgICAgcmFpc2UgV1NFcnJvcihmInVwZ3JhZGUgcmVqZWN0ZWQ6IHtzdGF0dXNfbGluZX0iKQoKICAgIGhl"
"YWRlcnM6IGRpY3Rbc3RyLCBzdHJdID0ge30KICAgIGZvciBsaW5lIGluIGxpbmVzWzE6XToKICAgICAgICBpZiBiIjoiIG5v"
"dCBpbiBsaW5lOgogICAgICAgICAgICBjb250aW51ZQogICAgICAgIGssIHYgPSBsaW5lLnNwbGl0KGIiOiIsIDEpCiAgICAg"
"ICAgaGVhZGVyc1trLnN0cmlwKCkuZGVjb2RlKCJsYXRpbi0xIikubG93ZXIoKV0gPSB2LnN0cmlwKCkuZGVjb2RlKCJsYXRp"
"bi0xIikKICAgIGV4cGVjdCA9IF9hY2NlcHRfa2V5KGtleSkuZGVjb2RlKCkKICAgIGdvdCA9IGhlYWRlcnMuZ2V0KCJzZWMt"
"d2Vic29ja2V0LWFjY2VwdCIsICIiKQogICAgaWYgZ290ICE9IGV4cGVjdDoKICAgICAgICByYWlzZSBXU0Vycm9yKCJiYWQg"
"c2VjLXdlYnNvY2tldC1hY2NlcHQgKHBvc3NpYmxlIGludGVyY2VwdGlvbikiKQogICAgcmV0dXJuIFdTQ29ubihzb2NrLCBp"
"c19jbGllbnQ9VHJ1ZSwgaW5pdGlhbD1yZXN0KSwgaGVhZGVycw=="
)
_WS_SRC = base64.b64decode(_WS_B64).decode("utf-8")
_ws_ns: dict = {"__name__": "inline_ws"}
exec(compile(_WS_SRC, "<inline-ws>", "exec"), _ws_ns)
# 把 WS 的公开名字带到本模块，这样下面的主体代码可以直接用
for _k, _v in list(_ws_ns.items()):
    if not _k.startswith("__"):
        globals()[_k] = _v
del _k, _v

# ======================================================================
# 服务端主体
# ======================================================================
"""
GFT 隧道服务端（部署在境外 VPS 上）

    python server.py --config config.server.json

伪装策略
--------
- 全程 TLS1.3；对非 WebSocket 的普通 HTTP 请求返回 404，看起来就是一台普通站点；
- WebSocket 路径可配置（默认 /ws），握手失败一律静默断开，不返回任何可判别信息；
- 应用层再叠一层 ChaCha20-Poly1305 + PSK 认证，即使前置 CDN / 反代被解开 TLS 也读不到内容。
"""


import argparse
import json
import logging
import os
import socket
import ssl
import struct
import sys
import threading
import time
from pathlib import Path



log = logging.getLogger("gft.server")

BUF = 65536


# ------------------------------------------------------------------ 工具

def load_psk(raw: str) -> bytes:
    raw = raw.strip()
    if raw.startswith("hex:"):
        return bytes.fromhex(raw[4:])
    if raw.startswith("b64:"):
        import base64
        return base64.b64decode(raw[4:])
    # 纯文本口令 -> 拉伸成 32 字节
    import hashlib
    return hashlib.sha256(raw.encode()).digest()


def fake_site(sock: socket.socket, path: str = "/") -> None:
    """对非 WebSocket 流量伪装成一个普通站点。

    PaaS 平台（Render / Koyeb 等）会定期请求 / 做健康检查，
    这类请求必须返回 2xx，否则实例会被判定不健康而反复重启。
    """
    healthy = path in ("/", "/index.html", "/health", "/healthz", "/ping")

    if healthy:
        body = (
            b"<!doctype html><html><head><meta charset=utf-8>"
            b"<title>GFT</title></head><body>"
            b"<h1>Service Online</h1></body></html>"
        )
        head = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            b"Cache-Control: no-store\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Connection: close\r\n"
            b"Server: nginx\r\n\r\n"
        )
    else:
        body = (b"<!doctype html><html><head><title>404 Not Found</title></head>"
                b"<body><h1>Not Found</h1></body></html>")
        head = (
            b"HTTP/1.1 404 Not Found\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Connection: close\r\n"
            b"Server: nginx\r\n\r\n"
        )
    try:
        sock.sendall(head + body)
    except Exception:
        pass


# 兼容旧名字
fake_404 = fake_site


# ------------------------------------------------------------------ 会话

class Session:
    """一条隧道（一对 客户端<->服务端）承载的多个 stream。"""

    def __init__(self, ws: WSConn, chan: proto.Channel, peer: str, max_streams: int) -> None:
        self.ws = ws
        self.chan = chan
        self.peer = peer
        self.max_streams = max_streams
        self.streams: dict[int, socket.socket] = {}
        self._pending: set[int] = set()
        self._dns: dict[tuple[str, int], tuple[list, float]] = {}
        self._dns_inflight: dict[tuple[str, int], threading.Event] = {}
        self._dns_lock = threading.Lock()
        self.lock = threading.Lock()      # 保护 streams 表
        self.wlock = threading.Lock()     # 保护隧道写
        self.dead = False
        self.bytes_up = 0
        self.bytes_down = 0

    # -------------------------------------------------- 发送
    def send(self, ctype: int, sid: int, payload: bytes = b"") -> None:
        if self.dead:
            return
        # 加密与写出必须在同一把锁内完成，否则多线程下 AEAD nonce 顺序
        # 会与字节流里的实际顺序不符，对端解密失败 → 隧道被拆。
        try:
            with self.wlock:
                blob = proto.pack(self.chan, ctype, sid, payload)
                self.ws.send(blob)
        except Exception as exc:  # noqa: BLE001
            self.shutdown(f"send failed: {exc}")

    # -------------------------------------------------- 收尾
    def shutdown(self, why: str = "") -> None:
        with self.lock:
            if self.dead:
                return
            self.dead = True
            socks = list(self.streams.values())
            self.streams.clear()
        for s in socks:
            try:
                s.close()
            except Exception:
                pass
        try:
            self.ws.close()
        except Exception:
            pass
        if why:
            log.info("[%s] session closed: %s (up=%d down=%d)", self.peer, why,
                     self.bytes_up, self.bytes_down)

    # -------------------------------------------------- 主循环
    def run(self) -> None:
        try:
            while not self.dead:
                blob = self.ws.recv()
                try:
                    ctype, sid, payload = proto.unpack(self.chan, blob)
                except Exception as exc:
                    self.shutdown(f"bad frame: {exc}")
                    return
                if ctype == proto.T_CONNECT:
                    self._on_connect(sid, payload)
                elif ctype == proto.T_DATA:
                    self._on_data(sid, payload)
                elif ctype == proto.T_CLOSE:
                    self._close_stream(sid, notify=False)
                elif ctype == proto.T_PING:
                    self.send(proto.T_PONG, sid, payload)
                # 其它类型忽略
        except (WSError, OSError, ssl.SSLError) as exc:
            self.shutdown(f"transport: {exc}")
        except Exception as exc:  # noqa: BLE001
            self.shutdown(f"unexpected: {exc}")
        else:
            self.shutdown("eof")

    # -------------------------------------------------- stream 管理
    def _on_connect(self, sid: int, payload: bytes) -> None:
        with self.lock:
            if len(self.streams) >= self.max_streams:
                self.send(proto.T_CONNECT_OK, sid, bytes([0x02]))  # refused
                return
            if sid in self._pending:
                return
            self._pending.add(sid)
        try:
            host, port, _ = proto.decode_addr(payload)
        except Exception as exc:
            log.warning("[%s] sid=%d bad addr: %s", self.peer, sid, exc)
            with self.lock:
                self._pending.discard(sid)
            self.send(proto.T_CONNECT_OK, sid, bytes([0x02]))
            return

        # 拨号必须异步：主循环同步拨号会把所有并发流串行化（首包解析尤其慢）
        threading.Thread(target=self._connect_worker, args=(sid, host, port),
                         daemon=True).start()

    def _connect_worker(self, sid: int, host: str, port: int) -> None:
        sock = None
        try:
            sock = self._dial(host, port)
        except Exception as exc:  # noqa: BLE001
            log.info("[%s] sid=%d connect %s:%s failed: %s", self.peer, sid, host, port, exc)
        with self.lock:
            self._pending.discard(sid)
            if sock is None or self.dead:
                ok = False
            else:
                ok = True
                self.streams[sid] = sock
        if not ok:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            self.send(proto.T_CONNECT_OK, sid, bytes([0x01]))  # failed
            return

        self.send(proto.T_CONNECT_OK, sid, bytes([0x00]))
        # 拨号线程直接转入下行泵，省掉一个线程
        self._pump_down(sid, sock)

    def _resolve(self, host: str, port: int):
        """带 TTL 缓存 + single-flight 的 DNS 解析。

        冷缓存下多个 stream 会同时请求同一域名；若各自发起 getaddrinfo，
        并发 DNS 会叠加成秒级延迟。这里保证同一 key 只有一个线程真正查询。
        """
        key = (host, port)
        now = time.time()
        with self._dns_lock:
            hit = self._dns.get(key)
            if hit and hit[1] > now:
                return hit[0]
            waiter = self._dns_inflight.get(key)
            owner = waiter is None
            if owner:
                waiter = threading.Event()
                self._dns_inflight[key] = waiter
        assert waiter is not None

        if not owner:
            waiter.wait(20)
            with self._dns_lock:
                hit = self._dns.get(key)
            if hit:
                return hit[0]
            # 领飞的那个失败了：由本次调用兜底自行解析

        addrs = None
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            addrs = [(f, s, p, sa) for f, s, p, _c, sa in infos]
            with self._dns_lock:
                if len(self._dns) > 2048:
                    self._dns.clear()
                self._dns[key] = (addrs, time.time() + 120)
            return addrs
        finally:
            with self._dns_lock:
                self._dns_inflight.pop(key, None)
            if addrs is None:
                # 解析失败：唤醒其他等待者，让它们自行重试
                waiter.set()
            else:
                waiter.set()

    def _dial(self, host: str, port: int) -> socket.socket:
        # 服务端解析域名 —— 绕开本地 DNS 污染
        addrs = self._resolve(host, port)
        # IPv4 优先：很多机器没有 IPv6 出口，AAA​A 先试会白等一整个 connect 超时
        addrs = sorted(addrs, key=lambda a: 0 if a[0] == socket.AF_INET else 1)
        last: Exception | None = None
        for family, stype, proto_num, sa in addrs:
            s = socket.socket(family, stype, proto_num)
            # IPv6 只给很短的试探窗口，失败立刻落到 IPv4
            s.settimeout(3 if family == socket.AF_INET6 else 12)
            try:
                s.connect(sa)
                s.settimeout(None)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                return s
            except Exception as exc:  # noqa: BLE001
                last = exc
                try:
                    s.close()
                except Exception:
                    pass
        raise last or OSError("no address")

    def _pump_down(self, sid: int, sock: socket.socket) -> None:
        """远端 -> 隧道。"""
        try:
            while not self.dead:
                data = sock.recv(BUF)
                if not data:
                    break
                self.bytes_down += len(data)
                if log.isEnabledFor(logging.DEBUG):
                    log.debug("[%s] down sid=%d %dB", self.peer, sid, len(data))
                self.send(proto.T_DATA, sid, data)
        except Exception as exc:  # noqa: BLE001
            if log.isEnabledFor(logging.DEBUG):
                log.debug("[%s] down sid=%d ended: %s", self.peer, sid, exc)
        finally:
            self._close_stream(sid, notify=True)

    def _on_data(self, sid: int, data: bytes) -> None:
        with self.lock:
            sock = self.streams.get(sid)
            pending = sid in self._pending
        if sock is None:
            log.warning("[%s] sid=%d DATA for unknown stream (%d B, pending=%s, known=%s)",
                        self.peer, sid, len(data), pending, len(self.streams))
            return
        self.bytes_up += len(data)
        try:
            sock.sendall(data)
        except Exception:
            self._close_stream(sid, notify=True)

    def _close_stream(self, sid: int, notify: bool) -> None:
        with self.lock:
            sock = self.streams.pop(sid, None)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
        if notify and not self.dead:
            self.send(proto.T_CLOSE, sid)


# ------------------------------------------------------------------ 服务

class Server:
    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg
        self.psk = load_psk(cfg["psk"])
        self.ws_path = cfg.get("ws_path", "/ws")
        self.max_streams = int(cfg.get("max_streams", 512))
        self.max_conns = int(cfg.get("max_conns", 1024))
        self.idle_timeout = int(cfg.get("idle_timeout", 600))
        # plain = 前置已经有 TLS 终结（Render / Koyeb / Cloudflare / nginx 反代）
        self.plain = bool(cfg.get("plain", False))
        self._conns = 0
        self._clock = threading.Lock()

        if self.plain:
            # 平台已经提供真证书，本节不再自建 TLS，应用层 AEAD 仍然保留
            self.ctx = None
            log.info("plain mode: TLS is terminated upstream (PaaS / reverse proxy)")
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cfg["cert"], cfg["key"])
            try:
                ctx.set_alpn_protocols(["http/1.1"])
            except Exception:
                pass
            self.ctx = ctx

    # --------------------------------------------------
    def serve_forever(self) -> None:
        host = self.cfg.get("listen_host", "0.0.0.0")
        port = int(self.cfg.get("listen_port", 443))
        srv = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(128)
        log.info("listening on %s:%d  ws_path=%s  max_streams=%d", host, port, self.ws_path, self.max_streams)
        while True:
            try:
                raw, addr = srv.accept()
            except KeyboardInterrupt:
                break
            except Exception as exc:  # noqa: BLE001
                log.warning("accept error: %s", exc)
                continue
            with self._clock:
                if self._conns >= self.max_conns:
                    raw.close()
                    continue
                self._conns += 1
            threading.Thread(target=self._guard, args=(raw, addr), daemon=True).start()

    def _guard(self, raw: socket.socket, addr) -> None:
        try:
            self._handle(raw, addr)
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s:%s] dropped: %s", addr[0], addr[1], exc)
        finally:
            with self._clock:
                self._conns -= 1

    # --------------------------------------------------
    def _handle(self, raw: socket.socket, addr) -> None:
        peer = f"{addr[0]}:{addr[1]}"
        raw.settimeout(15)
        conn = None
        try:
            if self.plain:
                conn = raw
                conn.settimeout(30)
            else:
                conn = self.ctx.wrap_socket(raw, server_side=True)
                conn.settimeout(30)

            try:
                ws, _headers = server_handshake(conn, path=self.ws_path)
            except WSError as exc:
                # 不是我们的客户端：装作普通站点（平台健康检查走这里）
                try:
                    fake_site(conn, getattr(exc, "path", "/") or "/")
                except Exception:
                    pass
                return

            hello = ws.recv()
            status, salt = proto.parse_hello(self.psk, hello)
            ws.send(proto.build_hello_reply(status))
            if status != proto.HS_OK:
                log.info("[%s] handshake rejected (status=%d)", peer, status)
                ws.close()
                return

            # 进入长连接阶段：清掉超时，靠 TCP keepalive + 客户端 PING 维持
            conn.settimeout(None)

            chan = proto.Channel(self.psk, salt, is_client=False)
            sess = Session(ws, chan, peer, self.max_streams)
            sess.run()
        except (ssl.SSLError, OSError, WSError):
            pass
        finally:
            try:
                (conn or raw).close()
            except Exception:
                pass


# ------------------------------------------------------------------ CLI

def main() -> int:
    ap = argparse.ArgumentParser(description="GFT tunnel server")
    ap.add_argument("--config", default="config.server.json")
    ap.add_argument("--host")
    ap.add_argument("--port", type=int)
    ap.add_argument("--plain", action="store_true",
                    help="前置已有 TLS 终结（PaaS / 反向代理），本进程监听明文 HTTP")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--genkey", action="store_true", help="生成一个随机 PSK 后退出")
    args = ap.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if args.genkey:
        import base64, secrets
        print("b64:" + base64.b64encode(secrets.token_bytes(32)).decode())
        return 0

    cfg_path = Path(args.config)
    # PaaS 场景下没有配置文件也能起（全部走环境变量），方便一键部署
    if cfg_path.exists():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    else:
        cfg = {"listen_host": "0.0.0.0", "listen_port": 8080, "ws_path": "/ws",
               "psk": os.environ.get("GFT_PSK", ""), "max_streams": 512,
               "max_conns": 1024, "idle_timeout": 600}
        log.warning("config not found (%s); falling back to environment variables", cfg_path)

    if args.host:
        cfg["listen_host"] = args.host
    if args.port:
        cfg["listen_port"] = args.port

    # ---- PaaS 适配 ----
    # Render / Koyeb / Railway 这类平台：TLS 在平台边缘终止，进程只监听 $PORT 的明文 HTTP
    env_port = os.environ.get("PORT", "").strip()
    if env_port.isdigit() and not args.port:
        cfg["listen_port"] = int(env_port)
    if args.plain or os.environ.get("GFT_PLAIN", "").strip() in ("1", "true", "yes"):
        cfg["plain"] = True
    if os.environ.get("GFT_PSK"):
        cfg["psk"] = os.environ["GFT_PSK"]
    if os.environ.get("GFT_PATH"):
        cfg["ws_path"] = os.environ["GFT_PATH"]
    if cfg.get("plain"):
        cfg["listen_host"] = cfg.get("listen_host") or "0.0.0.0"

    if not cfg.get("psk"):
        log.error("没有 psk：请在 config 里填 psk，或设置环境变量 GFT_PSK")
        return 2

    # plain 模式下证书由平台提供，跳过本地证书检查
    if not cfg.get("plain"):
        for key in ("cert", "key"):
            if not cfg.get(key):
                log.error("缺少 %s 配置", key)
                return 2
            p = Path(cfg[key])
            if not p.is_absolute():
                p = cfg_path.parent / p
            cfg[key] = str(p)
            if not p.exists():
                log.error("%s not found: %s (run gen_cert.py)", key, p)
                return 2

    Server(cfg).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
