namespace CodeBeam.UltimateAuth.InMemory;

// TODO: Complete atomicity for each operation.
public sealed class InMemoryAtomicCoordinator
{
    public SemaphoreSlim Gate { get; } = new(1, 1);
}
