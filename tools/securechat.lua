-- Wireshark dissector for SecureChat Binary Protocol v2.
-- Install: copy to ~/.local/lib/wireshark/plugins/ (or Help > About > Folders >
-- Personal Lua Plugins), then open docs/week1_rpc_capture.pcap.
-- Default port 9555 (demo); change with Decode As... > SECURECHAT.

local p = Proto("securechat", "SecureChat Protocol v2")

local types = { [1] = "REQUEST", [2] = "RESPONSE", [3] = "PUSH", [4] = "ERROR" }
local procs = { [1] = "Login", [2] = "ListGroups", [3] = "CreateGroup", [4] = "JoinGroup",
                [5] = "SendMessage", [6] = "LeaveGroup", [7] = "AskBot",
                [100] = "Push:NewMessage", [101] = "Push:MemberEvent" }

local f = p.fields
f.magic   = ProtoField.uint16("securechat.magic", "Magic", base.HEX)
f.version = ProtoField.uint8("securechat.version", "Version")
f.type    = ProtoField.uint8("securechat.type", "Msg type", base.DEC, types)
f.req     = ProtoField.uint32("securechat.request_id", "Request ID")
f.proc    = ProtoField.uint16("securechat.proc_id", "Proc", base.DEC, procs)
f.flags   = ProtoField.uint16("securechat.flags", "Flags", base.HEX)
f.seq     = ProtoField.uint32("securechat.seq", "Seq num")
f.len     = ProtoField.uint32("securechat.payload_len", "Payload length")
f.payload = ProtoField.bytes("securechat.payload", "Payload")
f.mac     = ProtoField.bytes("securechat.mac", "MAC")

local HDR = 20

local function one(buf, pinfo, tree)
  if buf:len() < HDR then return -DESEGMENT_ONE_MORE_SEGMENT end
  local plen = buf(16, 4):uint()
  local has_mac = bit.band(buf(10, 2):uint(), 2) ~= 0
  local total = HDR + plen + (has_mac and 32 or 0)
  if buf:len() < total then return -(total - buf:len()) end
  local t = tree:add(p, buf(0, total))
  t:add(f.magic, buf(0, 2)); t:add(f.version, buf(2, 1)); t:add(f.type, buf(3, 1))
  t:add(f.req, buf(4, 4)); t:add(f.proc, buf(8, 2)); t:add(f.flags, buf(10, 2))
  t:add(f.seq, buf(12, 4)); t:add(f.len, buf(16, 4))
  if plen > 0 then t:add(f.payload, buf(HDR, plen)) end
  if has_mac then t:add(f.mac, buf(HDR + plen, 32)) end
  local ty = types[buf(3, 1):uint()] or "?"
  local pr = procs[buf(8, 2):uint()] or tostring(buf(8, 2):uint())
  t:append_text(string.format(" — %s %s req=%d", ty, pr, buf(4, 4):uint()))
  pinfo.cols.info:append(string.format("[%s %s] ", ty, pr))
  return total
end

function p.dissector(buf, pinfo, tree)
  pinfo.cols.protocol = "SECURECHAT"
  pinfo.cols.info:clear()
  local off = 0
  while off < buf:len() do
    local r = one(buf(off):tvb(), pinfo, tree)
    if r < 0 then
      pinfo.desegment_offset = off
      pinfo.desegment_len = -r
      return
    end
    off = off + r
  end
end

DissectorTable.get("tcp.port"):add(9555, p)
DissectorTable.get("tcp.port"):add(9000, p)
