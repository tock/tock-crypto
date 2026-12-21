#[macro_export]
macro_rules! List {
    () => { () };
    ($t:ty $(, $r:ty)* $(,)?) => { ($t, $crate::List![$($r),*]) };
}
#[macro_export]
macro_rules! list {
    () => { () };
    ($e:expr $(, $r:expr)* $(,)?) => { ($e, $crate::list![$($r),*]) };
}
