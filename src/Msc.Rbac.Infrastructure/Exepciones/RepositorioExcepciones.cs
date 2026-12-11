using System.Security.Cryptography;
using Microsoft.Data.SqlClient;
using Msc.Rbac.Infrastructure.Datos;
namespace Msc.Rbac.Infrastructure.Excepciones;

/// <summary>Lo que se necesita para pedir una excepción.</summary>
public sealed record NuevaExcepcion(
    string Usuario, string Tipo, int IdSistema, int IdPerfilLegado, DateOnly Termina,
    string Motivo, string Ticket, int IdAdmin, string Operador, List<Adjunto> Adjuntos);

/// <summary>Cómo terminó una operación sobre excepciones.</summary>
public enum ResultadoExcepcion
{
    Correcta,
    NoExiste,          // ERR-01
    Desactivado,       // ERR-02
    PermisoInvalido,   // ERR-06
    FechaInvalida,     // ERR-11
    YaNoPendiente,     // ERR-05
    MismaPersona       // ERR-04
}

/// <summary>Excepciones temporales (concesión o retiro) y sus adjuntos de respaldo (T-19).</summary>
public sealed class RepositorioExcepciones(FabricaConexiones conexiones)
{
    // Guarda la excepción PENDIENTE, su evento y sus adjuntos, todo o nada.
    public async Task<ResultadoExcepcion> SolicitarAsync(NuevaExcepcion n, CancellationToken ct)
    {
        const string sql = """
            SET NOCOUNT ON;
            DECLARE @id int, @estado varchar(12);
            SELECT @id = id_colaborador, @estado = estado FROM rbac.colaborador WHERE dc_usuario = @usuario;
            IF @id IS NULL BEGIN SELECT 'NOEXISTE'; RETURN; END
            IF @estado <> 'ACTIVO' BEGIN SELECT 'DESACTIVADO'; RETURN; END
            IF NOT EXISTS (SELECT 1 FROM dbo.tb_perfil
                           WHERE dc_perfil = @perfil AND dc_sistema = @sistema AND dm_vigente = 'S')
                BEGIN SELECT 'PERFIL'; RETURN; END

            INSERT rbac.excepcion (id_colaborador, dc_sistema, dc_perfil, tipo, justificacion, ticket,
                                   fecha_inicio, fecha_termino, solicitada_por)
            VALUES (@id, @sistema, @perfil, @tipo, @motivo, @ticket, CAST(SYSUTCDATETIME() AS date), @termina, @admin);
            DECLARE @excepcion int = SCOPE_IDENTITY();

            INSERT rbac.evento_auditoria (id_operacion, tipo_evento, id_operador, id_colaborador, ticket, justificacion, detalle)
            VALUES (NEWID(), 'EXCEPCION_SOLICITADA', @operador, @id, @ticket, @motivo,
                    CONCAT(N'{"idExcepcion":', @excepcion, N',"tipo":"', @tipo, N'"}'));
            SELECT CAST(SCOPE_IDENTITY() AS varchar(20));
            """;

        await using var cn = conexiones.Crear();
        await cn.OpenAsync(ct);
        await using var tx = (SqlTransaction)await cn.BeginTransactionAsync(ct);

        try
        {
            // 1. La excepción y su evento
            await using var cmd = new SqlCommand(sql, cn, tx);
            cmd.Parameters.AddWithValue("@usuario", n.Usuario);
            cmd.Parameters.AddWithValue("@sistema", n.IdSistema);
            cmd.Parameters.AddWithValue("@perfil", n.IdPerfilLegado);
            cmd.Parameters.AddWithValue("@tipo", n.Tipo);
            cmd.Parameters.AddWithValue("@motivo", n.Motivo);
            cmd.Parameters.AddWithValue("@ticket", n.Ticket);
            cmd.Parameters.AddWithValue("@termina", n.Termina);
            cmd.Parameters.AddWithValue("@admin", n.IdAdmin);
            cmd.Parameters.AddWithValue("@operador", n.Operador);
            var respuesta = (string?)await cmd.ExecuteScalarAsync(ct);

            if (!long.TryParse(respuesta, out var idEvento))
            {
                await tx.RollbackAsync(ct);
                return respuesta switch
                {
                    "NOEXISTE" => ResultadoExcepcion.NoExiste,
                    "DESACTIVADO" => ResultadoExcepcion.Desactivado,
                    _ => ResultadoExcepcion.PermisoInvalido
                };
            }

            // 2. Los adjuntos, colgados del evento (la bitácora no deja borrarlos ni cambiarlos)
            foreach (var a in n.Adjuntos)
            {
                await using var adj = new SqlCommand("""
                    INSERT rbac.adjunto_auditoria (id_evento, nombre_archivo, tipo_contenido, contenido, sha256)
                    VALUES (@evento, @nombre, @tipo, @contenido, @sha)
                    """, cn, tx);
                adj.Parameters.AddWithValue("@evento", idEvento);
                adj.Parameters.AddWithValue("@nombre", a.Nombre);
                adj.Parameters.AddWithValue("@tipo", a.TipoContenido);
                adj.Parameters.AddWithValue("@contenido", a.Contenido);
                adj.Parameters.AddWithValue("@sha", SHA256.HashData(a.Contenido));
                await adj.ExecuteNonQueryAsync(ct);
            }

            await tx.CommitAsync(ct);
            return ResultadoExcepcion.Correcta;
        }
        catch (SqlException ex) when (ex.Number == 547) // ck_exc_fechas: más de 180 días (RI-04)
        {
            await tx.RollbackAsync(ct);
            return ResultadoExcepcion.FechaInvalida;
        }
    }
}