using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.SqlClient;
using Msc.Rbac.Infrastructure.Datos;
namespace Msc.Rbac.Infrastructure.Aplicaciones;

/// <summary>
/// Revisa el código y la clave de una aplicación satélite contra rbac.aplicacion.clave_hash (CP-42).
/// Guarda los hash en memoria 1 minuto: con 600 consultas por segundo no se puede ir a SQL en cada una.
/// </summary>
public sealed class AutenticadorAplicaciones(FabricaConexiones conexiones)
{
    private readonly ConcurrentDictionary<int, (byte[]? Hash, long Hasta)> memoria = new();

    public async Task<bool> EsValidaAsync(int dcSistema, string clave, CancellationToken ct)
    {
        if (clave == "")
            return false;

        var ahora = Environment.TickCount64;
        if (!memoria.TryGetValue(dcSistema, out var guardado) || guardado.Hasta < ahora)
        {
            guardado = (await LeerHashAsync(dcSistema, ct), ahora + 60_000);
            memoria[dcSistema] = guardado;
        }

        // Comparación en tiempo constante: no revela cuántos bytes de la clave coinciden
        return guardado.Hash is not null
            && CryptographicOperations.FixedTimeEquals(guardado.Hash, SHA256.HashData(Encoding.UTF8.GetBytes(clave)));
    }

    private async Task<byte[]?> LeerHashAsync(int dcSistema, CancellationToken ct)
    {
        await using var cn = conexiones.Crear();
        await cn.OpenAsync(ct);
        await using var cmd = new SqlCommand(
            "SELECT clave_hash FROM rbac.aplicacion WHERE dc_sistema = @sistema AND activa = 1", cn);
        cmd.Parameters.AddWithValue("@sistema", dcSistema);
        return await cmd.ExecuteScalarAsync(ct) as byte[];
    }
}