package davsync

import (
	"testing"

	"github.com/yetone/magpie/internal/backup"
	"github.com/yetone/magpie/internal/settings"
)

func TestProxyPoolsChangeProviderHashAndKeepSecretOnKeylessMerge(t *testing.T) {
	localPool := settings.ProxyPool{ID: "pool1", Name: "Local", Kind: "deno", Endpoint: "https://local.example.test", Token: "local-token"}
	remotePool := settings.ProxyPool{ID: "pool1", Name: "Remote", Kind: "deno", Endpoint: "https://remote.example.test"}
	local := backup.Bundle{ProxyPools: &[]settings.ProxyPool{localPool}}
	remote := backup.Bundle{ProxyPools: &[]settings.ProxyPool{remotePool}}
	if hashes(local)["providers"] == hashes(remote)["providers"] {
		t.Fatal("a pool change did not change provider hash")
	}
	take(&local, remote, "providers")
	if local.ProxyPools == nil || len(*local.ProxyPools) != 1 || (*local.ProxyPools)[0].Endpoint != remotePool.Endpoint || (*local.ProxyPools)[0].Token != localPool.Token {
		t.Fatalf("keyless merge did not preserve local token: %+v", local.ProxyPools)
	}
}
