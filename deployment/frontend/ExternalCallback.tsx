import { Box, Button, CircularProgress, TextField, Typography } from "@mui/material";
import { useEffect, useRef, useState } from "react";
import { send2FALogin } from "../../../../api/api.ts";
import { LoginResponse } from "../../../../api/user.ts";
import { useAppDispatch } from "../../../../redux/hooks.ts";
import { refreshUserSession } from "../../../../redux/thunks/session.ts";

export default function ExternalCallback() {
  const dispatch = useAppDispatch();
  const started = useRef(false);
  const [error, setError] = useState("");
  const [ticket, setTicket] = useState("");
  const [otp, setOtp] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    const params = new URLSearchParams(window.location.search);
    const code = params.get("code"), state = params.get("state"), issuer = params.get("iss");
    window.history.replaceState({}, "", window.location.pathname);
    if (!code || !state) { setError("登录未完成，请返回登录页重试。"); return; }
    fetch("/api/v4/session/external/finish", {
      method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, state, issuer }),
    }).then(async (response) => {
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "登录失败，请重试。");
      if (body.code === 203) { setTicket(body.data); return; }
      if (body.code && body.code !== 0) throw new Error("登录失败，请重试。");
      dispatch(refreshUserSession(body.data as LoginResponse, null));
    }).catch((e) => setError(e instanceof Error ? e.message : "登录失败，请重试。"));
  }, [dispatch]);

  const verify = async () => {
    try {
      setBusy(true);
      const result = await dispatch(send2FALogin({ otp, session_id: ticket }));
      dispatch(refreshUserSession(result, null));
    } catch { setError("验证码不正确，请重试。"); } finally { setBusy(false); }
  };

  return <Box sx={{ maxWidth: 400, mx: "auto", mt: 8, p: 3 }}>
    <Typography variant="h6">用尽欢账号登录</Typography>
    {error && <Typography color="error" sx={{ mt: 2 }}>{error}</Typography>}
    {ticket ? <Box component="form" onSubmit={(e) => { e.preventDefault(); void verify(); }}>
      <TextField autoFocus fullWidth sx={{ mt: 2 }} label="双重验证代码" value={otp} onChange={(e) => setOtp(e.target.value)} />
      <Button type="submit" disabled={busy || !otp} variant="contained" fullWidth sx={{ mt: 2 }}>验证并登录</Button>
    </Box> : !error && <CircularProgress sx={{ mt: 3 }} />}
    {error && !ticket && <Button href="/session" sx={{ mt: 2 }}>返回登录</Button>}
  </Box>;
}
